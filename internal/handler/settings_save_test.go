package handler

import (
	"context"
	"database/sql"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"
	"golang.org/x/crypto/bcrypt"
	"ovpnmonitor/internal/auth"
	"ovpnmonitor/internal/db"
	"ovpnmonitor/internal/openvpn"
	"ovpnmonitor/internal/tracker"
	"ovpnmonitor/internal/wireguard"
)

// newTestPanel wires a panel over a fresh migrated database. The raw *sql.DB is
// returned alongside the db.DB wrapper so tests can seed tables directly, which
// includes writing rows in an older schema's shape to exercise a migration. The
// returned cookie is an authenticated session.
func newTestPanel(t *testing.T) (*http.ServeMux, *db.DB, *sql.DB, *http.Cookie) {
	t.Helper()
	sqldb, err := sql.Open("sqlite3", filepath.Join(t.TempDir(), "t.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sqldb.Close() })
	database := db.New(sqldb)
	if err := database.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	sessions := auth.NewSessionStore(time.Hour)
	token := sessions.Create()

	mux := http.NewServeMux()
	Register(mux, Deps{
		DB: database, Sessions: sessions,
		OVPNOnline: &tracker.OnlineTracker{}, WGOnline: &tracker.OnlineTracker{},
		Certs: &openvpn.CertWhitelist{}, WGRegistry: &wireguard.Registry{},
		IPP: &openvpn.IPPStore{},
		SessionTTL: time.Hour, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	return mux, database, sqldb, &http.Cookie{Name: "session", Value: token}
}

// Saving one settings section must leave every other section's values intact.
// The form for a section only carries its own fields, so a handler that blindly
// wrote every known key would blank the rest — disabling whole subsystems.
func TestSavingOneSectionLeavesOthersIntact(t *testing.T) {
	mux, database, _, cookie := newTestPanel(t)

	before, _ := database.GetAllSettings(context.Background())

	form := url.Values{
		"wireguard_conf":              {"/etc/wireguard/wg1.conf"},
		"wireguard_interface":         {"wg1"},
		"wireguard_handshake_timeout": {"240s"},
	}
	req := httptest.NewRequest(http.MethodPost, "/settings/wireguard", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "/settings/wireguard?saved=1" {
		t.Errorf("redirect = %q, want /settings/wireguard?saved=1", loc)
	}

	after, _ := database.GetAllSettings(context.Background())

	if after["wireguard_interface"] != "wg1" {
		t.Errorf("wireguard_interface = %q, want wg1", after["wireguard_interface"])
	}
	// Everything the WireGuard form did not carry must be byte-identical.
	for key, want := range before {
		if strings.HasPrefix(key, "wireguard_") {
			continue
		}
		if after[key] != want {
			t.Errorf("key %q was clobbered: %q -> %q", key, want, after[key])
		}
	}
}

// A section POST must not be able to write keys outside its own allow-list,
// even when the request body smuggles them in.
func TestSectionCannotWriteForeignKeys(t *testing.T) {
	mux, database, _, cookie := newTestPanel(t)

	form := url.Values{
		"wireguard_interface": {"wg1"},
		"openvpn_status_log":  {"/tmp/evil.log"}, // not owned by this section
		"addr":                {"0.0.0.0:9999"},  // would also trigger a restart
	}
	req := httptest.NewRequest(http.MethodPost, "/settings/wireguard", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	after, _ := database.GetAllSettings(context.Background())
	if after["openvpn_status_log"] != "/var/log/openvpn/status.log" {
		t.Errorf("foreign key written: openvpn_status_log = %q", after["openvpn_status_log"])
	}
	if after["addr"] != "0.0.0.0:80" {
		t.Errorf("foreign key written: addr = %q", after["addr"])
	}
	// addr is untouched, so no restart should have been signalled either.
	if loc := rec.Header().Get("Location"); strings.Contains(loc, "restarting=1") {
		t.Errorf("unexpected restart signalled: %q", loc)
	}
}

// An empty password field means "keep the current password", never "clear it".
func TestEmptyPasswordKeepsExistingHash(t *testing.T) {
	mux, database, _, cookie := newTestPanel(t)
	before, _ := database.GetAllSettings(context.Background())

	form := url.Values{"addr": {"0.0.0.0:80"}, "admin_user": {"admin"}, "poll_interval": {"10s"}, "admin_pass": {""}}
	req := httptest.NewRequest(http.MethodPost, "/settings/general", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(cookie)
	mux.ServeHTTP(httptest.NewRecorder(), req)

	after, _ := database.GetAllSettings(context.Background())
	if after["admin_pass"] != before["admin_pass"] {
		t.Errorf("admin_pass changed on empty submit")
	}
}

// Every GET under /settings serves the SPA (the React router resolves the
// section client-side and redirects bare /settings itself); unknown paths get
// the SPA fallback, never a 404, so refreshes on client routes keep working.
func TestSettingsRouting(t *testing.T) {
	mux, _, _, cookie := newTestPanel(t)

	for _, tc := range []struct {
		path string
		want int
	}{
		{"/settings", http.StatusOK},
		{"/settings/general", http.StatusOK},
		{"/settings/openvpn", http.StatusOK},
		{"/settings/wireguard", http.StatusOK},
		{"/settings/nope", http.StatusOK}, // SPA fallback, client router 404s
	} {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Errorf("GET %s = %d, want %d", tc.path, rec.Code, tc.want)
		}
	}
}

// Settings pages stay behind auth after the route split.
func TestSettingsRequiresAuth(t *testing.T) {
	mux, _, _, _ := newTestPanel(t)
	for _, p := range []string{"/settings", "/settings/general", "/settings/wireguard"} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		if loc := rec.Header().Get("Location"); loc != "/panel/login" {
			t.Errorf("GET %s without session redirected to %q, want /panel/login", p, loc)
		}
	}
}

// A section that does not own admin_user must not be able to change the
// password — a password manager autofilling an unrelated page would otherwise
// silently rotate the admin credential.
func TestForeignSectionCannotChangePassword(t *testing.T) {
	mux, database, _, cookie := newTestPanel(t)
	before, _ := database.GetAllSettings(context.Background())

	form := url.Values{"wireguard_interface": {"wg1"}, "admin_pass": {"hunter2"}}
	req := httptest.NewRequest(http.MethodPost, "/settings/wireguard", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(cookie)
	mux.ServeHTTP(httptest.NewRecorder(), req)

	after, _ := database.GetAllSettings(context.Background())
	if after["admin_pass"] != before["admin_pass"] {
		t.Error("admin_pass changed from a section that does not own it")
	}
}

// The General section still applies a real password change, stored hashed.
func TestGeneralSectionChangesPassword(t *testing.T) {
	mux, database, _, cookie := newTestPanel(t)
	before, _ := database.GetAllSettings(context.Background())

	form := url.Values{"admin_user": {"admin"}, "admin_pass": {"a-new-password"}}
	req := httptest.NewRequest(http.MethodPost, "/settings/general", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(cookie)
	mux.ServeHTTP(httptest.NewRecorder(), req)

	after, _ := database.GetAllSettings(context.Background())
	if after["admin_pass"] == before["admin_pass"] {
		t.Fatal("admin_pass was not updated")
	}
	if err := bcrypt.CompareHashAndPassword([]byte(after["admin_pass"]), []byte("a-new-password")); err != nil {
		t.Errorf("stored password is not a bcrypt hash of the new value: %v", err)
	}
}

// panel_timezone accepts IANA identifiers only, and is exposed to the SPA.
func TestPanelTimezoneSetting(t *testing.T) {
	mux, database, _, cookie := newTestPanel(t)
	post := func(tz string) int {
		form := url.Values{"panel_timezone": {tz}}
		req := httptest.NewRequest(http.MethodPost, "/settings/general", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec.Code
	}

	if got, _ := database.GetSetting(context.Background(), "panel_timezone"); got != "UTC" {
		t.Fatalf("default panel_timezone = %q, want UTC", got)
	}
	if code := post("Not/AZone"); code != http.StatusBadRequest {
		t.Errorf("invalid zone status = %d, want 400", code)
	}
	if got, _ := database.GetSetting(context.Background(), "panel_timezone"); got != "UTC" {
		t.Errorf("invalid zone was stored: %q", got)
	}
	if code := post("Asia/Tehran"); code != http.StatusSeeOther {
		t.Errorf("valid zone status = %d, want 303", code)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/panel-config", nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if body := rec.Body.String(); !strings.Contains(body, `"timezone":"Asia/Tehran"`) {
		t.Errorf("/api/panel-config = %s", body)
	}
}
