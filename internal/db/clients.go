package db

import (
	"context"
	"database/sql"

	"ovpnmonitor/internal/model"
	"ovpnmonitor/internal/timeutil"
)

func (d *DB) UpsertKnownClient(ctx context.Context, name string) error {
	const s = `INSERT OR IGNORE INTO clients (common_name) VALUES (?)`
	_, err := d.db.ExecContext(ctx, s, name)
	return err
}

func (d *DB) UpdateClientVPNAddress(ctx context.Context, name, ip string) error {
	_, err := d.db.ExecContext(ctx,
		`UPDATE clients SET vpn_address = ? WHERE common_name = ?`, ip, name)
	return err
}

// ClientProtocolSplit returns a client's all-time traffic grouped into
// WireGuard sessions vs everything else, for the detail page's per-protocol
// breakdown. One query, no per-session iteration.
func (d *DB) ClientProtocolSplit(ctx context.Context, commonName string) (ovpn, wireguard int64, err error) {
	err = d.db.QueryRowContext(ctx, `
		SELECT
			COALESCE(SUM(CASE WHEN s.protocol != 'wireguard' THEN s.bytes_received + s.bytes_sent ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN s.protocol  = 'wireguard' THEN s.bytes_received + s.bytes_sent ELSE 0 END), 0)
		FROM sessions s
		JOIN clients c ON c.id = s.client_id
		WHERE c.common_name = ?`, commonName).Scan(&ovpn, &wireguard)
	return
}

// joinCondition returns the session LEFT JOIN predicate for a period kind
// (see timeutil.PeriodFor). The bounded kinds bind the cutoff — Unix seconds —
// twice; "current" binds nothing. All comparisons are integer comparisons of
// absolute instants, so no timezone is involved. The returned fragment is
// a fixed internal constant (no user input), so concatenating it is injection-safe.
func joinCondition(kind string) string {
	switch kind {
	case "today":
		// Today's window: include sessions started today, still-open sessions,
		// and sessions that ended today. A still-open session that began before
		// midnight only over-counts its (small) pre-midnight portion.
		return ` AND (s.connected_since >= ? OR s.disconnected_at IS NULL OR s.disconnected_at >= ?)`
	case "week", "15d", "month", "60d", "90d":
		// Longer windows: include sessions that started within the window, or
		// closed sessions that ended within it. Deliberately exclude still-open
		// sessions that began before the window, whose full cumulative bytes
		// (potentially weeks of history) would otherwise be counted.
		return ` AND (s.connected_since >= ? OR (s.disconnected_at IS NOT NULL AND s.disconnected_at >= ?))`
	case "current":
		// Current usage: only still-open sessions (OpenVPN and WireGuard), i.e.
		// the traffic of the connection(s) the client is on right now.
		return ` AND s.disconnected_at IS NULL`
	default:
		return ""
	}
}

// QueryClients aggregates every client's traffic within period.
func (d *DB) QueryClients(ctx context.Context, period timeutil.Period) ([]model.Client, error) {
	query := `
		SELECT
			c.common_name,
			c.real_address,
			c.vpn_address,
			COALESCE(SUM(s.bytes_received), 0)                AS bytes_received,
			COALESCE(SUM(s.bytes_sent), 0)                    AS bytes_sent,
			COALESCE(SUM(s.bytes_received + s.bytes_sent), 0) AS total_traffic,
			COALESCE(MAX(s.connected_since), 0)               AS connected_since,
			c.last_seen
		FROM clients c
		LEFT JOIN sessions s ON s.client_id = c.id` + joinCondition(period.Kind) + `
		GROUP BY c.id
		ORDER BY total_traffic DESC`

	var (
		rows *sql.Rows
		err  error
	)
	if period.Bounded {
		rows, err = d.db.QueryContext(ctx, query, period.Cutoff, period.Cutoff)
	} else {
		rows, err = d.db.QueryContext(ctx, query)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var clients []model.Client
	for rows.Next() {
		var c model.Client
		if err := rows.Scan(
			&c.CommonName, &c.RealAddress, &c.VPNAddress,
			&c.BytesReceived, &c.BytesSent,
			&c.TotalTraffic, &c.ConnectedSince, &c.LastSeen,
		); err != nil {
			return nil, err
		}
		c.BytesReceivedReadable = FormatBytes(c.BytesReceived)
		c.BytesSentReadable = FormatBytes(c.BytesSent)
		c.TotalTrafficReadable = FormatBytes(c.TotalTraffic)
		clients = append(clients, c)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return clients, nil
}

func (d *DB) ClientByVPNAddress(ctx context.Context, vpnAddr string) (*model.Client, error) {
	const q = `
		SELECT
			c.common_name,
			c.vpn_address,
			COALESCE(SUM(s.bytes_received), 0),
			COALESCE(SUM(s.bytes_sent), 0),
			COALESCE(SUM(s.bytes_received + s.bytes_sent), 0),
			COALESCE(MAX(s.connected_since), 0),
			c.last_seen
		FROM clients c
		LEFT JOIN sessions s ON s.client_id = c.id
		WHERE c.vpn_address = ?
		GROUP BY c.id`
	var c model.Client
	err := d.db.QueryRowContext(ctx, q, vpnAddr).Scan(
		&c.CommonName, &c.VPNAddress,
		&c.BytesReceived, &c.BytesSent,
		&c.TotalTraffic, &c.ConnectedSince, &c.LastSeen,
	)
	if err != nil {
		return nil, err
	}
	c.BytesReceivedReadable = FormatBytes(c.BytesReceived)
	c.BytesSentReadable = FormatBytes(c.BytesSent)
	c.TotalTrafficReadable = FormatBytes(c.TotalTraffic)
	return &c, nil
}

// ClientByName returns a client's all-time aggregate keyed on common name,
// including the last-known real (public) address. Used by the client detail page.
func (d *DB) ClientByName(ctx context.Context, commonName string) (*model.Client, error) {
	const q = `
		SELECT
			c.common_name,
			c.real_address,
			c.vpn_address,
			COALESCE(SUM(s.bytes_received), 0),
			COALESCE(SUM(s.bytes_sent), 0),
			COALESCE(SUM(s.bytes_received + s.bytes_sent), 0),
			COALESCE(MAX(s.connected_since), 0),
			c.last_seen
		FROM clients c
		LEFT JOIN sessions s ON s.client_id = c.id
		WHERE c.common_name = ?
		GROUP BY c.id`
	var c model.Client
	err := d.db.QueryRowContext(ctx, q, commonName).Scan(
		&c.CommonName, &c.RealAddress, &c.VPNAddress,
		&c.BytesReceived, &c.BytesSent,
		&c.TotalTraffic, &c.ConnectedSince, &c.LastSeen,
	)
	if err != nil {
		return nil, err
	}
	c.BytesReceivedReadable = FormatBytes(c.BytesReceived)
	c.BytesSentReadable = FormatBytes(c.BytesSent)
	c.TotalTrafficReadable = FormatBytes(c.TotalTraffic)
	return &c, nil
}

// ClientStatsByName aggregates one client's traffic within period.
func (d *DB) ClientStatsByName(ctx context.Context, commonName string, period timeutil.Period) (*model.Client, error) {
	query := `
		SELECT
			c.common_name,
			c.vpn_address,
			COALESCE(SUM(s.bytes_received), 0),
			COALESCE(SUM(s.bytes_sent), 0),
			COALESCE(SUM(s.bytes_received + s.bytes_sent), 0),
			COALESCE(MAX(s.connected_since), 0),
			c.last_seen
		FROM clients c
		LEFT JOIN sessions s ON s.client_id = c.id` + joinCondition(period.Kind) + `
		WHERE c.common_name = ?
		GROUP BY c.id`
	var row *sql.Row
	if period.Bounded {
		row = d.db.QueryRowContext(ctx, query, period.Cutoff, period.Cutoff, commonName)
	} else {
		row = d.db.QueryRowContext(ctx, query, commonName)
	}
	var c model.Client
	if err := row.Scan(
		&c.CommonName, &c.VPNAddress,
		&c.BytesReceived, &c.BytesSent,
		&c.TotalTraffic, &c.ConnectedSince, &c.LastSeen,
	); err != nil {
		return nil, err
	}
	c.BytesReceivedReadable = FormatBytes(c.BytesReceived)
	c.BytesSentReadable = FormatBytes(c.BytesSent)
	c.TotalTrafficReadable = FormatBytes(c.TotalTraffic)
	return &c, nil
}

func (d *DB) SumAllTraffic(ctx context.Context) (sent, recv uint64, err error) {
	const q = `SELECT COALESCE(SUM(bytes_sent), 0), COALESCE(SUM(bytes_received), 0) FROM sessions`
	err = d.db.QueryRowContext(ctx, q).Scan(&sent, &recv)
	return
}

// AllClientNames returns the common_name of every row in the clients table.
//
// Rows are pruned by the revoked-client reaper (see DeleteClientData and
// main.reapRevokedClients) once a name leaves BOTH validity sources (the
// certificate whitelist and the WireGuard peer registry), but that runs on an
// interval — so between a removal and the next reap pass this list can still
// hold a just-removed name. Callers therefore continue to intersect it with the
// union of both sources to exclude such clients from counts and listings; the
// reaper then removes them entirely on its next tick.
func (d *DB) AllClientNames(ctx context.Context) ([]string, error) {
	rows, err := d.db.QueryContext(ctx, `SELECT common_name FROM clients`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	return names, rows.Err()
}

// DeleteClientData permanently removes every row belonging to a single client
// across all per-client tables — sessions and clients — in one transaction,
// returning the number of rows deleted from each for audit logging.
// It is the cleanup counterpart to the append-only write path: once a client's
// certificate is revoked or removed, its owner's data is purged outright rather
// than kept and filtered at read time, so the database does not grow without bound.
//
// sessions is deleted explicitly (rather than left to the clients→sessions
// ON DELETE CASCADE) for two reasons: the exact per-table count is needed for the
// audit log, and it removes any dependence on the foreign_keys pragma being enabled
// on the executing connection.
func (d *DB) DeleteClientData(ctx context.Context, name string) (sessionRows, clientRows int64, err error) {
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback()

	res, err := tx.ExecContext(ctx,
		`DELETE FROM sessions WHERE client_id IN (SELECT id FROM clients WHERE common_name = ?)`, name)
	if err != nil {
		return 0, 0, err
	}
	sessionRows, _ = res.RowsAffected()

	// WireGuard counter baselines are keyed by pubkey but carry the peer name;
	// deleting them here keeps the state table from accumulating rows for
	// removed peers. Not separately counted — it is poller bookkeeping, not
	// user-visible data.
	if _, err = tx.ExecContext(ctx,
		`DELETE FROM wg_peer_state WHERE name = ?`, name); err != nil {
		return 0, 0, err
	}

	res, err = tx.ExecContext(ctx,
		`DELETE FROM clients WHERE common_name = ?`, name)
	if err != nil {
		return 0, 0, err
	}
	clientRows, _ = res.RowsAffected()

	if err := tx.Commit(); err != nil {
		return 0, 0, err
	}
	return sessionRows, clientRows, nil
}
