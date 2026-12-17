package warehouse

import "testing"

func TestClassify(t *testing.T) {
	en := []Table{{Name: "a"}, {DB: "x", Name: "b"}}
	for _, c := range []struct {
		sql  string
		hit  int
		deny bool
	}{
		{"SELECT * FROM hanzo.a", 1, false},
		{"SELECT * FROM a JOIN x.b USING (org)", 2, false},
		{"SELECT * FROM \"hanzo\".`a`", 1, false},
		{"SELECT * FROM other.a", 0, false},
		{"SELECT 'a' FROM hanzo.c -- a", 0, false},
		{"INSERT INTO hanzo.a (org) VALUES ('1')", 1, false},
		{"CREATE TABLE IF NOT EXISTS hanzo.a (org String) ENGINE = MergeTree ORDER BY org", 1, false},
		{"ALTER TABLE hanzo.a ADD COLUMN IF NOT EXISTS z UInt8", 1, false},
		{"ALTER TABLE hanzo.a DELETE WHERE 1", 0, true},
		{"ALTER TABLE hanzo.a DROP PARTITION 'q'", 0, true},
		{"ALTER TABLE hanzo.a ADD COLUMN z UInt8, DROP COLUMN org", 0, true},
		{"ALTER TABLE hanzo.a ADD CONSTRAINT c CHECK 1", 0, true},
		{"DELETE FROM hanzo.a WHERE 1", 0, true},
		{"TRUNCATE TABLE hanzo.a", 0, true},
		{"DROP TABLE hanzo.a", 0, true},
		{"RENAME TABLE hanzo.a TO hanzo.q", 0, true},
		{"CREATE DICTIONARY hanzo.d (k UInt64) PRIMARY KEY k SOURCE(CLICKHOUSE(TABLE 'a')) LAYOUT(FLAT()) LIFETIME(0)", 0, true},
		{"CREATE MATERIALIZED VIEW hanzo.m TO hanzo.t AS SELECT org FROM hanzo.a", 0, true},
		{"DROP TABLE hanzo.c", 0, false},
	} {
		hit, err := Classify(c.sql, "hanzo", en)
		if (err != nil) != c.deny || len(hit) != c.hit {
			t.Errorf("%q: hit %d, err %v; want hit %d, deny %v", c.sql, len(hit), err, c.hit, c.deny)
		}
	}
}
