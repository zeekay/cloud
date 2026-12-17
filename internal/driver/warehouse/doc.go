// Package warehouse is how plugin children reach the datastore (the ClickHouse-derived
// warehouse) without a connection of their own. The host holds the connections and
// runs each statement a child asks over the child's session; the child holds a Remote,
// and the host's own code holds a Local.
//
// A statement is one stream. A read streams its rows back in bounded messages, so the
// host holds one batch of a result however long it is, and a reader that stops
// reading stops the read. Cancelling the call resets the stream, and the host's
// statement ends with it. A write is answered once, after the warehouse confirmed it;
// an answer that never arrives is ErrUnknown, and nothing is asked twice.
package warehouse

//
// # Scope
//
// Each statement runs under a Scope the host decides: the verified request's org, or the
// tables a background grant names for the app. The pool puts it on the statement as the
// server settings SQL_org and SQL_grant (the grant is the comma-fenced
// list of tables, or ",*," for the host's own code). A table in Enrolled has a row
// policy and an insert constraint that read them:
//
//	CREATE ROW POLICY OR REPLACE tenant ON db.t USING org = getSetting('SQL_org') OR position(getSetting('SQL_grant'), ',db.t,') > 0 OR position(getSetting('SQL_grant'), ',*,') > 0 TO <pool user>
//	ALTER TABLE db.t ADD CONSTRAINT IF NOT EXISTS own1 CHECK <the same condition>
//
// The host creates them under its own credential (Config.AdminUser), when it opens the
// pool for tables that exist, and before the first statement that names a table that
// does not have them yet; a table a child creates is enrolled after its CREATE. Doing it
// again changes nothing. Adding a constraint checks no row already there: a row whose
// org no request carries stays in the table, and is hidden from every scoped read.
// Unenrol is the rollback (rows untouched); nothing enrols again until restart.
//
// A child cannot name the settings: Screen refuses any SQL_ word, a second statement and
// any statement that does not begin with a read, write or table definition. The pool's
// user holds no access management and no grant on system tables or table functions. A
// setting the host did not set is an error on the server, so a statement with no scope
// fails and does not read. A policy governs reads and inserts, not a mutation, so for an
// enrolled table a child may only read, insert, create or add a column: DELETE, UPDATE,
// DROP, TRUNCATE, RENAME, EXCHANGE, a dictionary, and a materialized view over it are
// refused. A table that must be deleted from is marked Mutate, and its apps use the named
// operations Purge and DropPartition, in which the host puts the verified org.
