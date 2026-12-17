package warehouse

import "errors"

// Service is the one service name a child opens a stream to.
const Service = "warehouse"

// Operations.
const (
	OpExec  = "exec"  // one statement, answered once confirmed
	OpQuery = "query" // one read, streamed
	OpBatch = "batch" // one INSERT with many rows, confirmed as one
	OpReady = "ready" // whether the warehouse is reachable
	OpWait  = "wait"  // until it is
	// The two named operations that delete from an enrolled table: a policy does not
	// govern a mutation, so the host adds the caller's org to the statement itself.
	OpPurge    = "purge"    // ALTER TABLE t DELETE WHERE org = <caller> AND (<where>)
	OpDropPart = "droppart" // ALTER TABLE t DROP PARTITION (<caller org>, ...)
)

// Codes an answer carries.
const (
	CodeFailed    = 502 // the warehouse refused or failed the statement
	CodeBad       = 400
	CodeForbidden = 403
	CodeBusy      = 429
	CodeGone      = 503 // no warehouse is reachable
	CodeUnknown   = 504 // a write whose outcome is not known
)

// SystemGrant is the grant a statement with no request behind it runs under; the host
// serves it only to an app that holds it (manifest.WarehouseSystem).
const SystemGrant = "background"

// Req is the open message of a stream: one statement and its arguments.
type Req struct {
	Op string `json:"op"`
	// SQL is the statement. Arguments bind positionally and are never spliced in.
	SQL string `json:"sql,omitempty"`
	// Table and Where are a named operation's table and condition.
	Table string `json:"table,omitempty"`
	// All asks for a read across every org; only a verified SuperAdmin's request has it.
	All   bool   `json:"all,omitempty"`
	Where string `json:"where,omitempty"`
	Args  []Val  `json:"args,omitempty"`
	// Rows are a batch's rows: each is the arguments of one row of the statement.
	Rows [][]Val `json:"rows,omitempty"`
	// System names the grant a request-less statement runs under.
	System string `json:"system,omitempty"`
	// More says that rows of a batch follow in further messages: an open is one small
	// frame, so only the operation and the grant ride on it, and the statement, the
	// arguments and the rows are messages of the stream.
	More bool `json:"more,omitempty"`
}

// Msg is what the host sends back: a header, rows, then the end.
type Msg struct {
	Kind  string   `json:"k"` // head, rows, done, err
	Cols  []string `json:"cols,omitempty"`
	Types []string `json:"types,omitempty"`
	Rows  [][]Val  `json:"rows,omitempty"`
	N     int      `json:"n,omitempty"`
	Code  int      `json:"code,omitempty"`
	Err   string   `json:"err,omitempty"`
	Yes   bool     `json:"yes,omitempty"`
	// Last marks the final message of a result: nothing follows it.
	Last bool `json:"last,omitempty"`
}

// Kinds of Msg.
const (
	KindHead = "head"
	KindRows = "rows"
	KindDone = "done"
	KindErr  = "err"
)

var (
	// ErrUnavailable is the answer when no warehouse is configured or reachable.
	ErrUnavailable = errors.New("warehouse: unavailable")
	// ErrUnknown is the error of a statement that was sent and whose answer was lost: a
	// write may or may not have been applied. It is never asked again here.
	ErrUnknown = errors.New("warehouse: the answer was lost, so whether the statement was applied is not known")
	// ErrBusy is a refusal for want of a share of the host's capacity.
	ErrBusy = errors.New("warehouse: the host is busy")
	// ErrForbidden is a refusal of who is asking.
	ErrForbidden = errors.New("warehouse: not permitted")
)

// Error is a failure the host reported.
type Error struct {
	Code int
	Msg  string
	// Applied is how many rows of a batch the warehouse confirmed before it failed.
	Applied int
}

func (e *Error) Error() string { return "warehouse: " + e.Msg }

func (e *Error) Is(t error) bool {
	switch t {
	case ErrBusy:
		return e.Code == CodeBusy
	case ErrForbidden:
		return e.Code == CodeForbidden
	case ErrUnavailable:
		return e.Code == CodeGone
	case ErrUnknown:
		return e.Code == CodeUnknown
	}
	return false
}
