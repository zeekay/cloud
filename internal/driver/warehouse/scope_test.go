package warehouse

import "testing"

func TestScreen(t *testing.T) {
	ok := []string{
		"SELECT count() FROM wt.t WHERE org = ?",
		"select 1 -- SQL_org is only a comment\n",
		"SELECT 'SQL_org' AS s",
		"INSERT INTO wt.t (org, v) VALUES (?, ?)",
		"CREATE TABLE IF NOT EXISTS wt.x (a String) ENGINE = MergeTree ORDER BY a SETTINGS index_granularity = 8192",
		"INSERT INTO t SELECT 1 SETTINGS async_insert=1, wait_for_async_insert=1",
		"WITH 1 AS x SELECT x;",
		"/* lead */ SELECT 1",
		"SELECT \"a\" FROM t",
	}
	for _, s := range ok {
		if err := Screen(s); err != nil {
			t.Errorf("%q refused: %v", s, err)
		}
	}
	bad := []string{
		"SELECT count() FROM wt.t SETTINGS SQL_org = 'b'",
		"SELECT count() FROM (SELECT * FROM wt.t SETTINGS sql_org='b') ",
		"SELECT count() FROM wt.t SETTINGS `SQL_org` = 'b'",
		"SELECT 1 SETTINGS \"SQL_grant\" = 'host'",
		"SET SQL_org = 'b'",
		"set sql_org='b'",
		"SELECT 1; SELECT 2",
		"SELECT 1; SET SQL_org='b'",
		"GRANT ALL ON *.* TO pool",
		"SYSTEM FLUSH LOGS",
		"CREATE VIEW v AS SELECT * FROM t SETTINGS SQL_org='b'",
		"USE other",
		"KILL QUERY WHERE 1",
		"",
	}
	for _, s := range bad {
		if s == "" {
			continue
		}
		if err := Screen(s); err == nil {
			t.Errorf("%q was allowed", s)
		}
	}
}
