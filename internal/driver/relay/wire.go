package relay

import "hanzo.ai/cloud/sdk/coord"

// The services the host registers on the session it holds with each child.
const (
	// ServiceKV is one Backend question: the open message is an Ask and the host
	// sends one Answer.
	ServiceKV = "kv"
	// ServiceBus is a child's whole use of the bus on one stream: it sends Commands
	// and the host sends Events, until either closes it.
	ServiceBus = "kv.bus"
)

// The Backend methods OpAsk carries.
const (
	AskJoin      = "join"
	AskLeave     = "leave"
	AskMembers   = "members"
	AskSpend     = "spend"
	AskTake      = "take"
	AskOnce      = "once"
	AskCommit    = "commit"
	AskUncommit  = "uncommit"
	AskCommitted = "committed"
	AskQuota     = "quota"
	AskCounted   = "counted"
	AskUnquota   = "unquota"
	AskSpan      = "span"
	AskGet       = "get"
	AskSet       = "set"
	AskRenew     = "renew"
	AskRelease   = "release"
	AskPing      = "ping"
)

// Ask is one Backend call. Durations are milliseconds.
type Ask struct {
	Method   string        `json:"method"`
	Key      string        `json:"key,omitempty"` // a key, or the set Members reads
	Keys     []string      `json:"keys,omitempty"`
	Scales   []int         `json:"scales,omitempty"`
	Limits   []int         `json:"limits,omitempty"`
	TTLs     []int64       `json:"ttls,omitempty"`
	TTL      int64         `json:"ttl,omitempty"`
	Period   int64         `json:"period,omitempty"`
	ID       string        `json:"id,omitempty"`
	Instance string        `json:"instance,omitempty"`
	Cents    int64         `json:"cents,omitempty"`
	N        int           `json:"n,omitempty"`
	Now      int64         `json:"now,omitempty"`
	Length   int64         `json:"length,omitempty"`
	Open     bool          `json:"open,omitempty"`
	Force    bool          `json:"force,omitempty"`
	Record   *coord.Record `json:"record,omitempty"`
	Tenant   bool          `json:"tenant,omitempty"`
	Val      []byte        `json:"val,omitempty"`
}

// Answer is what a Backend call returned. Which fields are set follows Method.
type Answer struct {
	OK      bool           `json:"ok,omitempty"`
	N       int64          `json:"n,omitempty"`
	At      int64          `json:"at,omitempty"` // unix milliseconds
	Ints    []int          `json:"ints,omitempty"`
	TTLs    []int64        `json:"ttls,omitempty"`
	Records []coord.Record `json:"records,omitempty"`
	Held    *coord.Record  `json:"held,omitempty"`
	Val     []byte         `json:"val,omitempty"`
	Code    int            `json:"code,omitempty"`
	Err     string         `json:"err,omitempty"`
}

// Answer's Code and Err say a question was refused: Unavailable when the KV did
// not answer, otherwise the reason.
const (
	CodeUnavailable = 503
	CodeForbidden   = 403
	CodeBad         = 400
	CodeFailed      = 502
	CodeBusy        = 429
)

// Command is what a child says on its bus stream.
type Command struct {
	Do      string `json:"do"` // "pub", "sub" or "unsub"
	Channel string `json:"channel"`
	Msg     []byte `json:"msg,omitempty"`
	Seq     uint64 `json:"seq"` // echoed on the Event that answers it
}

const (
	DoPub   = "pub"
	DoSub   = "sub"
	DoUnsub = "unsub"
)

// Event is what the host says on a bus stream: the answer to a Command (Seq set),
// a message that arrived on Channel, or a gap on it.
type Event struct {
	Kind    string `json:"kind"` // "done", "msg" or "gap"
	Seq     uint64 `json:"seq,omitempty"`
	Channel string `json:"channel,omitempty"`
	Msg     []byte `json:"msg,omitempty"`
	N       int    `json:"n,omitempty"` // for a publish: how many connections received it
	Code    int    `json:"code,omitempty"`
	Err     string `json:"err,omitempty"`
}

const (
	EventDone = "done"
	EventMsg  = "msg"
	EventGap  = "gap"
)
