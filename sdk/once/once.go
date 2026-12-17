package once

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	luxlog "github.com/luxfi/log"
	"hanzo.ai/cloud/sdk/dialect"
	"hanzo.ai/cloud/sdk/tenure"
	"zap-proto.io/zip"
)

// Max bounds a key, and any other reference a caller makes up: a handle, not a
// document.
const Max = 128

// Stale is how long a claim may be held with nothing recorded before it is taken to
// belong to a request that stopped (a crash, a restart) between claiming its key and
// settling or releasing it. A request that is still at work holds its claim for the
// length of one carrier or provider call per thing it makes, which is seconds; this
// is far past that, so a slow request is not mistaken for a stopped one.
const Stale = 15 * time.Minute

// Stuck is the code of the 409 a request meets on a claim held past Stale. Whether
// the first request acted is unknown, so the key is never given back by time alone:
// that could do the thing twice. The caller finds out whether it was done (tel lists
// by clientRef; a person can say whether the message arrived) and, if it was not,
// sends it again under a new key.
const Stuck = "idempotency_key_stuck"

// Clean trims a caller's key or reference and refuses, with a 400, one that is not
// valid UTF-8, is too long or holds a control character, so what is claimed or
// stored is what was meant. A value that is not UTF-8 is refused here because
// neither engine can store it: no retry of it could ever succeed, so it is the
// caller's to fix, not a "try again". what names the value in the refusal
// ("Idempotency-Key", "clientRef").
func Clean(what, v string) (string, error) {
	v = strings.TrimSpace(v)
	if !utf8.ValidString(v) {
		return "", zip.Errorf(http.StatusBadRequest, "%s must be valid UTF-8", what)
	}
	if utf8.RuneCountInString(v) > Max {
		return "", zip.Errorf(http.StatusBadRequest, "%s is at most %d characters", what, Max)
	}
	for _, r := range v {
		if unicode.IsControl(r) {
			return "", zip.Errorf(http.StatusBadRequest, "%s must not contain control characters", what)
		}
	}
	return v, nil
}

// Facts digests the request a key was first used for. Fields are length-framed (%q)
// so no two requests share a digest by shifting text between fields.
func Facts(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		fmt.Fprintf(h, "%q\n", p)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Schema is the claims table named table, for its owner's migration. table is the
// owner's constant, never a caller's value. made_id holds what the key made, as Do
// recorded it; it is empty while the claim is held and nothing is recorded.
func Schema(table string) string {
	return `
CREATE TABLE IF NOT EXISTS ` + table + ` (
  org   TEXT NOT NULL,
  kind  TEXT NOT NULL,
  idem  TEXT NOT NULL,
  facts TEXT NOT NULL,
  made_id TEXT NOT NULL DEFAULT '',
  claimed BIGINT NOT NULL DEFAULT 0,
  PRIMARY KEY (org, kind, idem)
);`
}

// Keys is one owner's claims table.
type Keys struct {
	db     *sql.DB
	fields *tenure.Fields
	table  string
	sealed bool
	log    luxlog.Logger
}

// New is the claims table named table in db, migrated by its owner with Schema.
// fields are the owner's store's sealed-column keys; the claim's blind index is made
// with them. sealed says what a key made is personal data, kept sealed to its
// claim's row; otherwise it is kept as given (an id). log is the process's default
// when nil.
func New(db *sql.DB, fields *tenure.Fields, table string, sealed bool, log luxlog.Logger) *Keys {
	return &Keys{db: db, fields: fields, table: table, sealed: sealed, log: log}
}

// claim is what a key already names.
type claim struct {
	// fresh is true when this request made the claim and may go on to act.
	fresh bool
	// same is false when the key was first used for another request.
	same bool
	// made is what the key made as it is stored, empty while it is being made.
	made string
	// claimed is when the first request took the key.
	claimed time.Time
}

// claim takes the key for this act, or reports what it already names.
func (k *Keys) claim(ctx context.Context, org, kind, key, facts string) (claim, error) {
	if err := dialect.Text(org, kind, key); err != nil {
		return claim{}, fmt.Errorf("claim: %w", err)
	}
	blind := k.fields.Blind(k.table, "facts", facts)
	res, err := k.db.ExecContext(ctx,
		`INSERT INTO `+k.table+` (org,kind,idem,facts,claimed) VALUES ($1,$2,$3,$4,$5)
		 ON CONFLICT(org,kind,idem) DO NOTHING`, org, kind, key, blind, time.Now().Unix())
	if err != nil {
		return claim{}, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return claim{}, err
	} else if n == 1 {
		return claim{fresh: true, same: true}, nil
	}
	var held, made string
	var at int64
	if err := k.db.QueryRowContext(ctx,
		`SELECT facts,made_id,claimed FROM `+k.table+` WHERE org=$1 AND kind=$2 AND idem=$3`, org, kind, key).Scan(&held, &made, &at); err != nil {
		return claim{}, err
	}
	return claim{same: held == blind, made: made, claimed: time.Unix(at, 0)}, nil
}

// settle records what the key made, so a repeat is answered with it.
func (k *Keys) settle(ctx context.Context, org, kind, key, made string) error {
	if k.sealed {
		r := k.fields.Row(k.table, org, kind, key)
		made = r.Seal("made_id", made)
		if err := r.Err(); err != nil {
			return err
		}
	}
	_, err := k.db.ExecContext(ctx,
		`UPDATE `+k.table+` SET made_id=$1 WHERE org=$2 AND kind=$3 AND idem=$4`, made, org, kind, key)
	return err
}

// open reads back what settle stored.
func (k *Keys) open(org, kind, key, stored string) (string, error) {
	if !k.sealed {
		return stored, nil
	}
	r := k.fields.Row(k.table, org, kind, key)
	plain := r.Open("made_id", stored)
	return plain, r.Err()
}

// release gives a claim back when nothing was made under it, so the same key can be
// tried again. A claim that has made something is never released.
func (k *Keys) release(ctx context.Context, org, kind, key string) error {
	_, err := k.db.ExecContext(ctx,
		`DELETE FROM `+k.table+` WHERE org=$1 AND kind=$2 AND idem=$3 AND made_id=''`, org, kind, key)
	return err
}

// fault logs a claim the store failed to read or write. The caller's answer says
// what it means for them; this says why, to the operator.
func (k *Keys) fault(msg, org, kind string, err error) {
	log := k.log
	if log == nil {
		log = luxlog.Default()
	}
	if log != nil {
		log.Error("once: "+msg, "table", k.table, "org", org, "kind", kind, "err", err)
	}
}

// Act names what a key guards, in the words its answers use. Kind is the thing
// ("call", "message"), and the claim's kind: one key may name one of each kind.
// Done is what happens to it ("placed", "sent").
type Act struct {
	Kind string
	Done string
}

// Do runs act at most once per (org, a.Kind, key). With no key it only acts. k nil
// is a deployment that cannot check a key, and a keyed request is refused (503)
// rather than run unchecked.
//
// act does the work and answers what it made: the text the claim keeps, empty when
// nothing was made, which releases the claim. Made text with an error means the work
// was done and something after it failed; the claim is kept, so a retry does not do
// it again. find answers a repeat from the made text the first request recorded.
//
// A repeat that meets a claim with nothing recorded is 409: "already being <Done>"
// while the claim is younger than Stale, and 409 with code Stuck after (see Stuck).
func Do[T any](ctx context.Context, k *Keys, a Act, org, key, facts string,
	find func(made string) (*T, error), act func() (*T, string, error)) (*T, error) {
	if key == "" {
		out, _, err := act()
		return out, err
	}
	if k == nil {
		return nil, zip.Errorf(http.StatusServiceUnavailable, "no %s was %s: this deployment cannot check an Idempotency-Key", a.Kind, a.Done)
	}
	c, err := k.claim(ctx, org, a.Kind, key, facts)
	if err != nil {
		k.fault("claim not read", org, a.Kind, err)
		return nil, zip.Errorf(http.StatusServiceUnavailable, "no %s was %s: the request could not be checked, try again", a.Kind, a.Done)
	}
	switch {
	case !c.same:
		return nil, zip.Errorf(http.StatusConflict, "this Idempotency-Key was used for another %s: send a new key for a new one", a.Kind)
	case !c.fresh && c.made != "":
		made, err := k.open(org, a.Kind, key, c.made)
		if err != nil {
			k.fault("claim not opened", org, a.Kind, err)
			return nil, zip.Errorf(http.StatusInternalServerError, "this %s was %s and its answer could not be read", a.Kind, a.Done)
		}
		return find(made)
	case !c.fresh && time.Since(c.claimed) > Stale:
		return nil, &zip.HTTPError{Status: http.StatusConflict, Code: Stuck, Msg: fmt.Sprintf(
			"this %s may or may not have been %s: the request that first used this Idempotency-Key stopped before it finished; "+
				"find out whether it was %s before sending it again under a new key", a.Kind, a.Done, a.Done)}
	case !c.fresh:
		return nil, zip.Errorf(http.StatusConflict, "this %s is already being %s: ask again in a moment", a.Kind, a.Done)
	}
	out, made, err := act()
	if made == "" {
		if rerr := k.release(ctx, org, a.Kind, key); rerr != nil {
			k.fault("claim not released", org, a.Kind, rerr)
		}
		return out, err
	}
	if serr := k.settle(ctx, org, a.Kind, key, made); serr != nil {
		k.fault("claim not settled", org, a.Kind, serr)
	}
	return out, err
}
