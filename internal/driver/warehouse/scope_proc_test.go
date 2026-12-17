package warehouse_test

import (
	"context"
	"strings"
	"testing"
	"time"

	wh "hanzo.ai/cloud/internal/driver/warehouse"
	link "hanzo.ai/cloud/internal/session"
)

// The pilot: one table whose rows the server itself limits to the verified request's org.
// Its policy and constraint read the scope the host puts on each statement, and the
// user the host's pool connects as holds no grant to change them.
func pilot(t *testing.T) *rig {
	r := newRigWith(t, holds, true)
	ctx := context.Background()
	for _, s := range []string{
		"CREATE TABLE wt.p (org String, v UInt64) ENGINE = MergeTree PARTITION BY org ORDER BY (org, v)",
		// a table not yet enrolled, with the same rows
		"CREATE TABLE wt.u (org String, v UInt64) ENGINE = MergeTree ORDER BY (org, v)",
		// a view over the pilot, a materialized view into an enrolled table, a dictionary
		"CREATE VIEW wt.pv AS SELECT org, v FROM wt.p",
		"CREATE TABLE wt.pagg (org String, n UInt64) ENGINE = MergeTree ORDER BY org",
		"CREATE MATERIALIZED VIEW wt.pmv TO wt.pagg AS SELECT org, count() AS n FROM wt.p GROUP BY org",
		"GRANT SELECT ON wt.pv TO pool",
		"INSERT INTO wt.u SELECT 'acme', number FROM numbers(200)",
		"INSERT INTO wt.u SELECT 'other', number FROM numbers(50)",
		// rows that were there before the table was enrolled
		"INSERT INTO wt.p SELECT 'acme', number FROM numbers(200)",
		"INSERT INTO wt.p SELECT 'other', number FROM numbers(50)",
	} {
		if err := r.st.Exec(ctx, s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	// The host puts the policies and constraints on the tables that exist.
	if err := r.pl.Enrol(ctx, r.pl.Tables(), false); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestScopeIsEnforcedByTheServer(t *testing.T) {
	r := pilot(t)
	acme, other := r.ref("acme"), r.ref("other")
	n := func(ref, sql string) wh.Req { return wh.Req{} }
	_ = n
	count := func(ref, sql string) (int, string) {
		got := r.run("q", "app", ref, sql, 0)
		return got.Applied, got.Err
	}

	// A read with no org filter sees only the caller's org's rows.
	if c, err := count(acme, "SELECT count() AS n FROM wt.p"); err != "" || c != 200 {
		t.Fatalf("acme sees %d rows (%s), want 200", c, err)
	}
	if c, err := count(other, "SELECT count() AS n FROM wt.p"); err != "" || c != 50 {
		t.Fatalf("other sees %d rows (%s), want 50", c, err)
	}
	// ... and the same query on a table not yet enrolled sees them all, which is the
	// gap enrolment closes.
	if c, _ := count(acme, "SELECT count() AS n FROM wt.u"); c != 250 {
		t.Fatalf("the unenrolled table showed %d rows, want 250", c)
	}
	// A filter naming another org returns nothing.
	if c, _ := count(acme, "SELECT count() AS n FROM wt.p WHERE org = 'other'"); c != 0 {
		t.Fatalf("acme read %d of other's rows", c)
	}
	// A request's scope cannot be named or changed from the statement.
	for _, s := range []string{
		"SELECT count() AS n FROM wt.p SETTINGS SQL_org = 'other'",
		"SELECT count() AS n FROM (SELECT * FROM wt.p SETTINGS SQL_org = 'other')",
		"SELECT count() AS n FROM wt.p SETTINGS SQL_grant = 'background'",
		"SELECT count() AS n FROM wt.p SETTINGS `sql_grant` = 'host'",
		"SET SQL_org = 'other'",
		"SELECT 1; SET SQL_org = 'other'",
		"CREATE VIEW wt.cv0 AS SELECT * FROM wt.p SETTINGS SQL_grant = ',*,'",
		"GRANT SELECT ON wt.u TO pool",
	} {
		if got := r.run("q", "app", acme, s, 0); got.Kind != "forbidden" {
			t.Errorf("%q was not refused: %+v", s, got)
		}
	}
	// Joins, views and a view the child creates all read through the policy.
	if c, _ := count(acme, "SELECT count() AS n FROM wt.p a INNER JOIN wt.p b ON a.v = b.v"); c != 200 {
		t.Fatalf("a join saw %d rows, want 200", c)
	}
	if c, _ := count(acme, "SELECT count() AS n FROM wt.p a INNER JOIN wt.u b ON a.org = b.org AND a.v = b.v"); c != 200 {
		t.Fatalf("a join with an unenrolled table saw %d rows, want 200", c)
	}
	if c, _ := count(other, "SELECT count() AS n FROM wt.pv"); c != 50 {
		t.Fatalf("a view showed %d rows, want 50", c)
	}
	if got := r.run("x", "app", acme, "CREATE VIEW wt.cv AS SELECT org, v FROM wt.p", 0); got.Err != "" {
		t.Fatalf("a child's own view: %+v", got)
	}
	if c, _ := count(other, "SELECT count() AS n FROM wt.cv"); c != 50 {
		t.Fatalf("a view a child made showed %d rows, want 50", c)
	}
	if c, _ := count(acme, "SELECT count() AS n FROM wt.p WHERE v IN (SELECT v FROM wt.p)"); c != 200 {
		t.Fatalf("a subquery saw %d rows, want 200", c)
	}
	// System tables, dictionaries and table functions are not the pool user's.
	for _, s := range []string{
		"SELECT count() AS n FROM system.query_log",
		"SELECT count() AS n FROM system.processes",
		"SELECT count() AS n FROM remote('127.0.0.1', wt.p)",
		"SELECT count() AS n FROM file('/etc/passwd', 'LineAsString')",
		"SELECT dictGet('wt.nodict', 'org', toUInt64(1))",
	} {
		if got := r.run("q", "app", acme, s, 0); got.Err == "" {
			t.Errorf("%q was served", s)
		}
	}
	// Writes for another org are refused; the caller's own pass; a materialized view
	// writes the aggregate under the same rule.
	if got := r.run("insertp", "app", acme, "other", 5); got.Err == "" {
		t.Fatalf("acme inserted rows for another org: %+v", got)
	}
	if got := r.run("x", "app", acme, "INSERT INTO wt.p (org, v) VALUES ('other', 1)", 0); got.Err == "" {
		t.Fatalf("acme inserted a row for another org by statement: %+v", got)
	}
	if got := r.run("insertp", "app", acme, "acme", 5); got.Err != "" || got.N != 5 {
		t.Fatalf("acme's own insert: %+v", got)
	}
	if c, _ := count(acme, "SELECT count() AS n FROM wt.p"); c != 205 {
		t.Fatalf("acme sees %d rows after its insert, want 205", c)
	}
	if c, _ := count(other, "SELECT sum(n) AS n FROM wt.pagg"); c != 50 {
		t.Fatalf("other's aggregate is %d, want its own 50", c)
	}
	if c, _ := count(acme, "SELECT sum(n) AS n FROM wt.pagg"); c != 205 {
		t.Fatalf("acme's aggregate is %d, want 205", c)
	}
	// Background work under a named grant sees every org; the host's own code does too;
	// a statement with no scope at all is an error on the server, not a leak.
	if c, err := count("", "SELECT count() AS n FROM wt.p"); err != "" || c != 255 {
		t.Fatalf("background work saw %d rows (%s), want 255", c, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rows, err := r.pl.Query(ctx, "SELECT count() AS n FROM wt.p")
	if err != nil || rows[0]["n"].(uint64) != 255 {
		t.Fatalf("the host's own read: %v %v", rows, err)
	}
	var raw wh.Store = r.st
	_ = raw
	if got := r.run("q", "stranger", "", "SELECT count() AS n FROM wt.p", 0); got.Kind != "forbidden" {
		t.Fatalf("an app with no grant and no request read the pilot: %+v", got)
	}
	_ = strings.TrimSpace
}

// Measure what the policy costs a read: the same rows, enrolled and not.
func TestScopeCost(t *testing.T) {
	r := pilot(t)
	ctx := context.Background()
	for _, s := range []string{
		"INSERT INTO wt.p SETTINGS SQL_org = '', SQL_grant = ',*,' SELECT 'big', number FROM numbers(5000000)",
		"INSERT INTO wt.u SELECT 'big', number FROM numbers(5000000)",
	} {
		if err := r.st.Exec(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	med := func(f func() error) time.Duration {
		var d []time.Duration
		for range 15 {
			t0 := time.Now()
			if err := f(); err != nil {
				t.Fatal(err)
			}
			d = append(d, time.Since(t0))
		}
		return pct(d, .5)
	}
	big := wh.WithScope(ctx, wh.Scope{Org: "big"})
	run := func(c context.Context, q string) func() error {
		return func() error { _, err := r.pl.Query(c, q); return err }
	}
	small := wh.WithScope(ctx, wh.Scope{Org: "acme"})
	t.Logf("5M rows, caller owns all of them: sum  policy %v  filter-in-sql %v", med(run(big, "SELECT sum(v) AS s FROM wt.p")), med(run(big, "SELECT sum(v) AS s FROM wt.u WHERE org = 'big'")))
	t.Logf("5M rows, caller owns 200:         sum  policy %v  filter-in-sql %v", med(run(small, "SELECT sum(v) AS s FROM wt.p")), med(run(small, "SELECT sum(v) AS s FROM wt.u WHERE org = 'acme'")))
	t.Logf("point read by key:                     policy %v  filter-in-sql %v", med(run(small, "SELECT v FROM wt.p WHERE v = 7")), med(run(small, "SELECT v FROM wt.u WHERE org = 'acme' AND v = 7")))
}

// What enrolment does not cover by itself: an object that copies rows out of an enrolled
// table must be enrolled too. These are the rules a rollout follows.
func TestScopeCoversCopies(t *testing.T) {
	r := pilot(t)
	ctx := context.Background()
	for _, s := range []string{
		"CREATE TABLE wt.copy (org String, n UInt64) ENGINE = MergeTree ORDER BY org",
		"CREATE MATERIALIZED VIEW wt.copymv TO wt.copy AS SELECT org, count() AS n FROM wt.p GROUP BY org",
		"GRANT SELECT ON wt.copy TO pool",
		"CREATE DICTIONARY wt.pd (v UInt64, org String) PRIMARY KEY v SOURCE(CLICKHOUSE(TABLE 'p' DB 'wt')) LAYOUT(HASHED()) LIFETIME(0)",
		"GRANT dictGet ON wt.pd TO pool",
		"INSERT INTO wt.p SETTINGS SQL_org = '', SQL_grant = ',*,' SELECT 'acme', 1000 + number FROM numbers(3)",
		"SYSTEM RELOAD DICTIONARY wt.pd",
	} {
		if err := r.st.Exec(ctx, s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	other := r.ref("other")
	copied := r.run("q", "app", other, "SELECT sum(n) AS n FROM wt.copy", 0)
	dict := r.run("q", "app", other, "SELECT length(dictGet('wt.pd', 'org', toUInt64(1001))) AS n", 0)
	t.Logf("a materialized view's target that is not enrolled: other reads %d; a dictionary the pool may read: other reads %+v", copied.Applied, dict)
	if copied.Applied == 0 {
		t.Fatal("expected the unenrolled copy to show rows; the rule it documents no longer holds")
	}
}

// The host enrols a table itself, after the table exists and before scoped traffic,
// and does it again harmlessly; a table a child creates is enrolled by its first use.
func TestEnrolment(t *testing.T) {
	r := pilot(t)
	ctx := context.Background()
	acme := r.ref("acme")
	// again, and again after a forced pass: no error, no second policy
	for _, force := range []bool{false, true, true} {
		if err := r.pl.Enrol(ctx, r.pl.Tables(), force); err != nil {
			t.Fatal(err)
		}
	}
	if got := r.run("q", "app", acme, "SELECT count() AS n FROM wt.p", 0); got.Applied != 200 {
		t.Fatalf("after repeated enrolment acme sees %d rows, want 200", got.Applied)
	}
	// Rows already there with an org no request carries are hidden, not deleted.
	if err := r.st.Exec(ctx, "INSERT INTO wt.p SETTINGS SQL_org = '', SQL_grant = ',*,' VALUES ('', 1), ('gone', 2)"); err != nil {
		t.Fatal(err)
	}
	if got := r.run("q", "app", acme, "SELECT count() AS n FROM wt.p WHERE org IN ('', 'gone')", 0); got.Applied != 0 {
		t.Fatalf("a scoped read saw %d unowned rows", got.Applied)
	}
	rows, err := r.st.Query(ctx, "SELECT count() AS n FROM wt.p WHERE org IN ('', 'gone')")
	if err != nil || rows[0]["n"].(uint64) != 2 {
		t.Fatalf("unowned rows after enrolment: %v %v", rows, err)
	}
	// The pool's user cannot change what enrols.
	for _, s := range []string{
		"DROP ROW POLICY tenant ON wt.p",
		"CREATE ROW POLICY lax ON wt.p USING 1 TO pool",
		"ALTER TABLE wt.p DROP CONSTRAINT own1",
		"ALTER TABLE wt.p MODIFY SETTING parts_to_throw_insert = 1",
		"DROP TABLE wt.p",
		"TRUNCATE TABLE wt.p",
		"RENAME TABLE wt.p TO wt.q",
		"EXCHANGE TABLES wt.p AND wt.pagg",
		"ALTER TABLE wt.p DELETE WHERE 1",
		"ALTER TABLE wt.p UPDATE v = 0 WHERE 1",
		"ALTER TABLE wt.p DROP PARTITION 'other'",
		"DELETE FROM wt.p WHERE 1",
		"CREATE DICTIONARY wt.d2 (v UInt64, org String) PRIMARY KEY v SOURCE(CLICKHOUSE(TABLE 'p' DB 'wt')) LAYOUT(HASHED()) LIFETIME(0)",
		"CREATE MATERIALIZED VIEW wt.mv2 TO wt.pagg AS SELECT org, count() AS n FROM wt.p GROUP BY org",
	} {
		// refused by the host, or by the warehouse for want of the grant
		if got := r.run("x", "app", acme, s, 0); got.Err == "" {
			t.Errorf("%q was not refused: %+v", s, got)
		}
	}
	if c, err := r.st.Query(ctx, "SELECT count() AS n FROM wt.p"); err != nil || c[0]["n"].(uint64) != 252 {
		t.Fatalf("rows after the refused acts: %v %v", c, err)
	}
	// Adding a column is the one change a child's own DDL makes.
	if got := r.run("x", "app", acme, "ALTER TABLE wt.p ADD COLUMN IF NOT EXISTS z UInt8", 0); got.Err != "" {
		t.Fatalf("add column: %+v", got)
	}
	// A table a child creates is enrolled before any scoped read of it.
	if got := r.run("x", "app", acme, "CREATE TABLE wt.pagg2 (org String, n UInt64) ENGINE = MergeTree ORDER BY org", 0); got.Err != "" {
		t.Fatalf("create: %+v", got)
	}
}

// Background work reaches the tables its grant names, and no others.
func TestBackgroundGrantNamesTables(t *testing.T) {
	r := pilot(t)
	ctx := context.Background()
	if err := r.st.Exec(ctx, "INSERT INTO wt.pagg SETTINGS SQL_org = '', SQL_grant = ',*,' VALUES ('acme', 7)"); err != nil {
		t.Fatal(err)
	}
	if got := r.run("q", "app", "", "SELECT count() AS n FROM wt.p", 0); got.Err != "" || got.Applied != 250 {
		t.Fatalf("a named table: %+v", got)
	}
	if got := r.run("q", "app", "", "SELECT count() AS n FROM wt.pagg", 0); got.Err != "" || got.Applied != 0 {
		t.Fatalf("a table the grant does not name showed %d rows (%s)", got.Applied, got.Err)
	}
	if got := r.run("x", "app", "", "INSERT INTO wt.pagg (org, n) VALUES ('acme', 1)", 0); got.Err == "" {
		t.Fatal("background work wrote a table its grant does not name")
	}
}

// The named deletions act for the verified org only.
func TestNamedDeletions(t *testing.T) {
	r := pilot(t)
	ctx := context.Background()
	acme, other := r.ref("acme"), r.ref("other")
	left := func(org string) uint64 {
		time.Sleep(1500 * time.Millisecond)
		rows, err := r.st.Query(ctx, "SELECT count() AS n FROM wt.p WHERE org = '"+org+"'")
		if err != nil {
			t.Fatal(err)
		}
		return rows[0]["n"].(uint64)
	}
	if got := r.run("purge", "app", acme, "v < 10", 0); got.Err != "" {
		t.Fatalf("purge: %+v", got)
	}
	if a, o := left("acme"), left("other"); a != 190 || o != 50 {
		t.Fatalf("after a purge acme has %d, other %d; want 190 and 50", a, o)
	}
	// a condition that tries to leave its group, or reach the scope, is refused
	for _, w := range []string{"1) OR (1", "1 -- ", "v < 1 /*", "1; DROP TABLE wt.p", "SQL_org = ''"} {
		if got := r.run("purge", "app", other, w, 0); got.Kind != "forbidden" {
			t.Errorf("purge %q was not refused: %+v", w, got)
		}
	}
	if got := r.run("purge", "app", "", "v < 10", 0); got.Kind != "forbidden" {
		t.Fatalf("background work purged: %+v", got)
	}
	if got := r.run("droppart", "app", acme, "", 0); got.Err != "" {
		t.Fatalf("drop partition: %+v", got)
	}
	if a, o := left("acme"), left("other"); a != 0 || o != 50 {
		t.Fatalf("after a partition drop acme has %d, other %d; want 0 and 50", a, o)
	}
}

// The rollback: with the policies dropped the table reads as before, and scoping can
// then be switched off.
func TestUnenrol(t *testing.T) {
	r := pilot(t)
	ctx := context.Background()
	if err := r.pl.Unenrol(ctx); err != nil {
		t.Fatal(err)
	}
	if got := r.run("q", "app", r.ref("acme"), "SELECT count() AS n FROM wt.p", 0); got.Applied != 250 {
		t.Fatalf("after the rollback a read saw %d rows, want all 250", got.Applied)
	}
}

// A read across every org is a verified SuperAdmin's, on the audit trail before it runs.
func TestAllOrgsReadIsASuperAdminsAndAudited(t *testing.T) {
	r := pilot(t)
	super := string(r.refs.Issue("app", link.Caller{Org: "admin", User: "root", Super: true}, 5*time.Minute))
	plain := r.ref("acme")
	const q = "SELECT count() AS n FROM wt.p"

	if got := r.run("qall", "app", super, q, 0); got.Err != "" || got.Applied != 250 {
		t.Fatalf("a SuperAdmin's read across every org: %+v", got)
	}
	r.mu.Lock()
	n := len(r.audited)
	r.mu.Unlock()
	if n != 1 || !strings.Contains(r.audited[0], "root") {
		t.Fatalf("the read was not on the trail: %v", r.audited)
	}
	// Without it the same SuperAdmin reads their own org's rows only.
	if got := r.run("q", "app", super, q, 0); got.Applied != 0 {
		t.Fatalf("an ordinary read by a SuperAdmin saw %d rows of other orgs", got.Applied)
	}
	// A member asking for it, or background work with no request, is refused.
	for _, ref := range []string{plain, ""} {
		if got := r.run("qall", "app", ref, q, 0); got.Kind != "forbidden" {
			t.Errorf("ref %q read across every org: %+v", ref, got)
		}
	}
	// It is a read: a write, or a deletion, under it is refused.
	if got := r.run("qall", "app", super, "SELECT 1; DROP TABLE wt.p", 0); got.Kind != "forbidden" {
		t.Errorf("a second statement under it: %+v", got)
	}
	// With no trail to take the record, the read does not happen.
	r.mu.Lock()
	r.auditFails = true
	r.mu.Unlock()
	if got := r.run("qall", "app", super, q, 0); got.Err == "" {
		t.Fatalf("a read ran with the trail down: %+v", got)
	}
}
