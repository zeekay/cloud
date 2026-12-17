package coord

import (
	"context"
	"errors"
	"time"
)

// Valued is what a shared backend offers beyond counts: plain values under keys,
// each with a lifetime. The KV is one; Memory is not, because values on a process
// alone are a map the caller already has.
type Valued interface {
	// Get answers the value at key, and false when there is none.
	Get(ctx context.Context, key string) ([]byte, bool, error)
	// Set stores val at key for ttl, whoever held it.
	Set(ctx context.Context, key string, val []byte, ttl time.Duration) error
	// Renew stores val at key for ttl unless another value is held there, and answers
	// whether it did.
	Renew(ctx context.Context, key string, val []byte, ttl time.Duration) (bool, error)
	// Release deletes key only while it holds val.
	Release(ctx context.Context, key string, val []byte) error
	// Ping answers nil when the backend answers.
	Ping(ctx context.Context) error
}

// ErrNoValues is the answer on a deployment that shares no KV.
var ErrNoValues = errors.New("coord: this deployment shares no KV to keep values in")

// Values is a named set of values every pod of the deployment sees: a cache, or the
// claims one pod makes on a thing another must find. Keys are under the name, so
// two names never read each other.
type Values struct {
	c    *Coord
	v    Valued
	name string
}

// Values opens the named values, or nil when this deployment shares no KV (the
// caller has no one to share them with).
func (c *Coord) Values(name string) *Values {
	if !c.shared {
		return nil
	}
	v, ok := c.b.(Valued)
	if !ok {
		return nil
	}
	return &Values{c: c, v: v, name: name}
}

func (v *Values) key(k string) string { return v.c.Key("val:"+v.name, k) }

func (v *Values) Get(ctx context.Context, k string) ([]byte, bool, error) {
	return v.v.Get(ctx, v.key(k))
}

func (v *Values) Set(ctx context.Context, k string, val []byte, ttl time.Duration) error {
	return v.v.Set(ctx, v.key(k), val, ttl)
}

func (v *Values) Renew(ctx context.Context, k string, val []byte, ttl time.Duration) (bool, error) {
	return v.v.Renew(ctx, v.key(k), val, ttl)
}

func (v *Values) Release(ctx context.Context, k string, val []byte) error {
	return v.v.Release(ctx, v.key(k), val)
}

func (v *Values) Ping(ctx context.Context) error { return v.v.Ping(ctx) }
