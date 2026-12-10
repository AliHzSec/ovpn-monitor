package db

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"
	"ovpnmonitor/internal/model"
	"ovpnmonitor/internal/timeutil"
)

func newTestDB(t *testing.T) (*DB, *sql.DB) {
	t.Helper()
	sqldb, err := sql.Open("sqlite3", filepath.Join(t.TempDir(), "t.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sqldb.Close() })
	d := New(sqldb)
	if err := d.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	return d, sqldb
}

// OpenVPN sessions are keyed on the native ConnectedSinceT epoch, stored as an
// INTEGER. Re-reading the same connection (as after a panel restart, or a host
// timezone change) must update the same row, never open a second one that
// would re-count the connection's cumulative bytes.
func TestOpenVPNSessionIdentityIsTimezoneFree(t *testing.T) {
	d, sqldb := newTestDB(t)
	ctx := context.Background()
	since := time.Now().Add(-time.Hour).Unix()
	entry := model.LogEntry{CommonName: "alice", Protocol: "udp4", ConnectedSince: since,
		BytesReceived: 1000, BytesSent: 500}

	if err := d.ProcessLogEntries(ctx, []model.LogEntry{entry}); err != nil {
		t.Fatal(err)
	}
	// The process zone changing must not matter.
	orig := time.Local
	time.Local = time.FixedZone("Tehran", 3*3600+1800)
	defer func() { time.Local = orig }()
	entry.BytesReceived, entry.BytesSent = 2000, 800
	if err := d.ProcessLogEntries(ctx, []model.LogEntry{entry}); err != nil {
		t.Fatal(err)
	}

	var n int
	var stored int64
	var typ string
	if err := sqldb.QueryRow(`SELECT COUNT(*), MAX(connected_since), typeof(MAX(connected_since)) FROM sessions`).Scan(&n, &stored, &typ); err != nil {
		t.Fatal(err)
	}
	if n != 1 || stored != since || typ != "integer" {
		t.Fatalf("sessions = %d, connected_since = %d (%s); want 1, %d (integer)", n, stored, typ, since)
	}
	c, err := d.ClientByName(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if c.TotalTraffic != 2800 || c.ConnectedSince != since || c.LastSeen < since {
		t.Fatalf("client = %+v", c)
	}
}

func TestPeriodFiltersCompareUnixSeconds(t *testing.T) {
	d, sqldb := newTestDB(t)
	ctx := context.Background()
	now := time.Now().Unix()
	if _, err := sqldb.Exec(`INSERT INTO clients (id, common_name, last_seen) VALUES (1, 'bob', ?)`, now); err != nil {
		t.Fatal(err)
	}
	// One session that closed 10 days ago, one that closed an hour ago.
	if _, err := sqldb.Exec(`INSERT INTO sessions (client_id, connected_since, disconnected_at, bytes_received, protocol) VALUES
		(1, ?, ?, 100, 'udp4'), (1, ?, ?, 7, 'udp4')`,
		now-11*86400, now-10*86400, now-7200, now-3600); err != nil {
		t.Fatal(err)
	}
	week := timeutil.PeriodFor("week", time.UTC, time.Now())
	c, err := d.ClientStatsByName(ctx, "bob", week)
	if err != nil {
		t.Fatal(err)
	}
	if c.BytesReceived != 7 {
		t.Errorf("week bytes = %d, want 7", c.BytesReceived)
	}
	all, err := d.ClientStatsByName(ctx, "bob", timeutil.PeriodFor("all", time.UTC, time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	if all.BytesReceived != 107 {
		t.Errorf("all bytes = %d, want 107", all.BytesReceived)
	}
}

// A database still holding legacy local-time strings must not be used.
func TestMigrateRejectsLegacyTextTimestamps(t *testing.T) {
	d, sqldb := newTestDB(t)
	if _, err := sqldb.Exec(`INSERT INTO clients (common_name, last_seen) VALUES ('old', '2026-01-01 10:00:00')`); err != nil {
		t.Fatal(err)
	}
	err := d.Migrate(context.Background())
	if err == nil || !strings.Contains(err.Error(), "legacy text timestamps") {
		t.Fatalf("Migrate err = %v, want legacy timestamp error", err)
	}
}
