package store

import "database/sql"

// addedColumns are columns newer than the first release, added to databases
// created before them. Each needs a default, so that an older gate can still
// write to the file. fill, if any, sets the column for existing rows.
var addedColumns = []struct{ table, column, def, fill string }{
	{"quarantine", "rule", "TEXT NOT NULL DEFAULT ''", `UPDATE quarantine SET rule = ` + ruleOf("envelope")},
	{"quarantine", "destination", "TEXT NOT NULL DEFAULT ''", ""},
	{"outbox", "destination", "TEXT NOT NULL DEFAULT ''", ""},
}

// lateSchema needs the added columns. Deliveries are read one lane at a
// time, so the old index over all due rows is no longer used.
const lateSchema = `
CREATE INDEX IF NOT EXISTS outbox_lane_idx ON outbox(destination, url, next_attempt_at, created_at);
DROP INDEX IF EXISTS outbox_due_idx;
`

// migrate creates missing tables, columns and indexes. Once a database is
// up to date it writes nothing.
func migrate(db *sql.DB) error {
	if _, err := db.Exec(schema); err != nil {
		return err
	}
	if missing, err := missingColumns(db); err != nil {
		return err
	} else if len(missing) > 0 {
		if err := addColumns(db); err != nil {
			return err
		}
	}
	_, err := db.Exec(lateSchema)
	return err
}

// addColumns looks again inside a write transaction, since another process
// (the server, or a gate quarantine command) may be migrating the same file.
func addColumns(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	missing, err := missingColumns(tx)
	if err != nil {
		return err
	}
	for _, statement := range missing {
		if _, err := tx.Exec(statement); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// missingColumns returns the statements that add and fill the columns db
// lacks.
func missingColumns(db interface {
	QueryRow(string, ...any) *sql.Row
}) ([]string, error) {
	var out []string
	for _, c := range addedColumns {
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ?`, c.table, c.column).Scan(&n); err != nil {
			return nil, err
		}
		if n > 0 {
			continue
		}
		out = append(out, `ALTER TABLE `+c.table+` ADD COLUMN `+c.column+` `+c.def)
		if c.fill != "" {
			out = append(out, c.fill)
		}
	}
	return out, nil
}
