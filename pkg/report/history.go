package report

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	_ "modernc.org/sqlite"
)

// StoreHistory appends the same redacted snapshot used by the JSON report.
func StoreHistory(path string, data RunReportData) error {
	if path == "" {
		return fmt.Errorf("database_path is required")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	payload, err := GenerateJSON(data)
	if err != nil {
		return err
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return err
	}
	defer db.Close()
	if _, err = db.Exec("CREATE TABLE IF NOT EXISTS runs (run_id TEXT PRIMARY KEY, started_ns INTEGER NOT NULL, summary TEXT NOT NULL)"); err != nil {
		return err
	}
	_, err = db.Exec("INSERT INTO runs VALUES (?,?,?)", data.RunID, data.StartTime.UnixNano(), string(payload))
	return err
}

// History returns the latest 100 completed runs, including runs from earlier processes.
func History(path string) ([]json.RawMessage, error) {
	out := []json.RawMessage{}
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return out, nil
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	rows, err := db.Query("SELECT summary FROM runs ORDER BY started_ns DESC LIMIT 100")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var b []byte
		if err := rows.Scan(&b); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}
