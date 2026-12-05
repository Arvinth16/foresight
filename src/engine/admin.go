package engine

import (
	"context"
	"errors"
	"foresight/src/metrics"
	"regexp"
	"strings"
	"time"

	"foresight/src/contract"
	"foresight/src/sign"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// Deposit adds money to a fund. The administrator signs it offline; the gateway may only file it,
// and the executor applies it exactly once.
type Deposit struct {
	ID    string `json:"id" bson:"_id"`
	Fund  string `json:"fund" bson:"fund"`
	Pence int64  `json:"pence" bson:"pence"`
	At    int64  `json:"at" bson:"at"` // Unix milliseconds
	Sig   string `json:"sig,omitempty" bson:"sig,omitempty"`
}

func (d Deposit) Body() Deposit { d.Sig = ""; return d }

// RecordPut replaces a business record's data. Signed like a deposit; a newer At always wins.
type RecordPut struct {
	ID     string            `json:"id" bson:"_id"`
	Record string            `json:"record" bson:"record"`
	Data   map[string]string `json:"data" bson:"data"`
	At     int64             `json:"at" bson:"at"` // Unix milliseconds
	Sig    string            `json:"sig,omitempty" bson:"sig,omitempty"`
}

func (p RecordPut) Body() RecordPut { p.Sig = ""; return p }

var recordRE = regexp.MustCompile(`^[a-z]{1,32}/[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

const maxPence = 1 << 50

func fresh(at int64) bool { return at > 0 && at <= time.Now().UnixMilli()+60_000 }

func (s *Store) checkDeposit(d Deposit) error {
	if !contract.ValidID(d.ID) || !contract.ValidID(d.Fund) || d.Pence <= 0 || d.Pence > maxPence || !fresh(d.At) {
		return errors.New("invalid deposit")
	}
	if !sign.Verify(s.Reg.Admin, "deposit", d.Body(), d.Sig) {
		return errors.New("deposit is not signed by the administrator")
	}
	return nil
}

func (s *Store) checkRecord(p RecordPut) error {
	if !contract.ValidID(p.ID) || !recordRE.MatchString(p.Record) || len(p.Data) > 32 || !fresh(p.At) {
		return errors.New("invalid record change")
	}
	for k, v := range p.Data {
		if !contract.ValidID(k) || len(v) > 512 {
			return errors.New("invalid record field")
		}
	}
	if !sign.Verify(s.Reg.Admin, "record", p.Body(), p.Sig) {
		return errors.New("record change is not signed by the administrator")
	}
	return nil
}

// SubmitDeposit files a signed deposit. Filing twice is refused; nothing moves until the executor applies it.
func (s *Store) SubmitDeposit(ctx context.Context, d Deposit) error {
	if err := s.checkDeposit(d); err != nil {
		return err
	}
	_, err := s.c("deposits").InsertOne(ctx, d)
	return err
}

// SubmitRecord files a signed record change for the executor to apply.
func (s *Store) SubmitRecord(ctx context.Context, p RecordPut) error {
	if err := s.checkRecord(p); err != nil {
		return err
	}
	_, err := s.c("record_puts").InsertOne(ctx, p)
	return err
}

// applied marks a change as used, inside the caller's transaction. False means it was used already.
// It reads first: a failed insert would abort the whole transaction. Two executors racing here get a
// write conflict, and the loser's retry then sees the mark.
func (e *Executor) applied(ctx context.Context, key string) (bool, error) {
	if n, err := e.c("applied").CountDocuments(ctx, bson.M{"_id": key}); err != nil || n > 0 {
		return false, err
	}
	_, err := e.c("applied").InsertOne(ctx, bson.M{"_id": key, "at": time.Now().UTC()})
	return err == nil, err
}

// reject marks a filed change as used without applying it, so it is reported once, not every sweep.
// Only the gateway's path can have filed it, so it is also an incident.
func (e *Executor) reject(ctx context.Context, key string, why error) error {
	err := e.tx(ctx, func(ctx context.Context) error {
		if n, err := e.c("applied").CountDocuments(ctx, bson.M{"_id": key}); err != nil || n > 0 {
			return err
		}
		_, err := e.c("applied").InsertOne(ctx, bson.M{"_id": key, "at": time.Now().UTC(), "rejected": why.Error()})
		return err
	})
	metrics.Admin.WithLabelValues(strings.SplitN(key, "/", 2)[0], "rejected").Inc()
	return errors.Join(why, err, e.incident(ctx, "filed", key, why.Error()))
}

// ApplyDeposit checks the signature again, since the gateway could have filed anything.
func (e *Executor) ApplyDeposit(ctx context.Context, id string) error {
	d, err := one[Deposit](ctx, e.c("deposits"), id)
	if err != nil {
		return err
	}
	if err := e.checkDeposit(d); err != nil {
		return e.reject(ctx, "deposit/"+d.ID, err)
	}
	return e.tx(ctx, func(ctx context.Context) error {
		if ok, err := e.applied(ctx, "deposit/"+d.ID); !ok {
			return err
		}
		if _, err := e.c("funds").UpdateOne(ctx, bson.M{"_id": d.Fund}, bson.M{"$inc": bson.M{"available": d.Pence}}, options.UpdateOne().SetUpsert(true)); err != nil {
			return err
		}
		return e.outbox(ctx, "deposit", d.ID, d.Fund, d.Pence)
	})
}

// ApplyRecord refuses while an action holds or relies on the record, and ignores a change older than the last one applied.
func (e *Executor) ApplyRecord(ctx context.Context, id string) error {
	p, err := one[RecordPut](ctx, e.c("record_puts"), id)
	if err != nil {
		return err
	}
	if err := e.checkRecord(p); err != nil {
		return e.reject(ctx, "record/"+p.ID, err)
	}
	return e.tx(ctx, func(ctx context.Context) error {
		var cur struct {
			V       int64  `bson:"v"`
			Lock    string `bson:"lock"`
			Readers int    `bson:"readers"`
			PutAt   int64  `bson:"put_at"`
		}
		err := e.c("records").FindOne(ctx, bson.M{"_id": p.Record}).Decode(&cur)
		exists := err == nil
		if err != nil && !errors.Is(err, mongo.ErrNoDocuments) {
			return err
		}
		if exists && (cur.Lock != "" || cur.Readers > 0) {
			return ErrConflict // try again once the action finishes
		}
		if ok, err := e.applied(ctx, "record/"+p.ID); !ok {
			return err
		}
		if exists && cur.PutAt >= p.At {
			return nil // an older change arriving late never undoes a newer one
		}
		set := bson.M{"$set": bson.M{"data": p.Data, "put_at": p.At}, "$inc": bson.M{"v": 1}}
		if !exists {
			_, err = e.c("records").InsertOne(ctx, bson.M{"_id": p.Record, "data": p.Data, "put_at": p.At, "v": 1})
			return err
		}
		u, err := e.c("records").UpdateOne(ctx, bson.M{"_id": p.Record, "v": cur.V}, set)
		if err == nil && u.MatchedCount == 0 {
			return ErrConflict
		}
		return err
	})
}

// ApplyAdmin applies every filed change not yet used, oldest first. Changes to records in use wait for a later sweep.
func (e *Executor) ApplyAdmin(ctx context.Context) error {
	var errs []error
	for _, k := range []struct {
		coll, prefix string
		apply        func(context.Context, string) error
	}{{"deposits", "deposit/", e.ApplyDeposit}, {"record_puts", "record/", e.ApplyRecord}} {
		cur, err := e.c(k.coll).Aggregate(ctx, mongo.Pipeline{
			{{Key: "$lookup", Value: bson.M{"from": "applied", "let": bson.M{"k": bson.M{"$concat": bson.A{k.prefix, "$_id"}}},
				"pipeline": bson.A{bson.M{"$match": bson.M{"$expr": bson.M{"$eq": bson.A{"$_id", "$$k"}}}}}, "as": "used"}}},
			{{Key: "$match", Value: bson.M{"used": bson.M{"$size": 0}}}},
			{{Key: "$sort", Value: bson.M{"at": 1}}},
			{{Key: "$limit", Value: 500}},
			{{Key: "$project", Value: bson.M{"_id": 1}}},
		})
		if err != nil {
			return err
		}
		var ids []struct {
			ID string `bson:"_id"`
		}
		if err := cur.All(ctx, &ids); err != nil {
			return err
		}
		for _, x := range ids {
			err := k.apply(ctx, x.ID)
			switch {
			case err == nil:
				metrics.Admin.WithLabelValues(strings.TrimSuffix(k.prefix, "/"), "applied").Inc()
			case errors.Is(err, ErrConflict):
				metrics.Admin.WithLabelValues(strings.TrimSuffix(k.prefix, "/"), "waiting").Inc()
			default:
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// Applied reports whether the executor has used a filed change, and why it refused it if it did.
// kind is "deposit" or "record".
func (s *Store) Applied(ctx context.Context, kind, id string) (done bool, rejected string, err error) {
	if kind != "deposit" && kind != "record" {
		return false, "", errors.New("unknown kind")
	}
	var m struct {
		Rejected string `bson:"rejected"`
	}
	err = s.c("applied").FindOne(ctx, bson.M{"_id": kind + "/" + id}).Decode(&m)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return false, "", nil
	}
	return err == nil && m.Rejected == "", m.Rejected, err
}
