package engine

import "context"

type Fund struct {
	ID        string `json:"id" bson:"_id"`
	Available int64  `json:"available" bson:"available"`
	Held      int64  `json:"held" bson:"held"`
}

func (s *Store) Fund(ctx context.Context, id string) (Fund, error) {
	return one[Fund](ctx, s.c("funds"), id)
}
