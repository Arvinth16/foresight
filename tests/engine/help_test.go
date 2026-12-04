package engine_test

import "foresight/src/audit"

func fake(id string, n int64, prev string) audit.Entry {
	return audit.New(id, n, "settled", "nobody", "", prev)
}
