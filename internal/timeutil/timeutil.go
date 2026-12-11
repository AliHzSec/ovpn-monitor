// Package timeutil is the single place the panel deals with wall-clock time.
//
// The rules it enforces:
//
//   - Every stored or transmitted event timestamp is a Unix timestamp in
//     seconds (UTC by definition). There is no timezone in the data.
//   - The server's operating-system timezone is never consulted. main sets
//     time.Local to UTC at startup, and nothing here uses time.Local.
//   - The admin-chosen panel timezone (the panel_timezone setting, an IANA
//     identifier) is a presentation concern. On the backend it is used for
//     exactly one thing: deciding where calendar periods such as "today" begin.
//     The frontend uses it to render dates.
//
// Zone data is embedded (time/tzdata), so resolving "Asia/Tehran" works even on
// a host without /usr/share/zoneinfo and never depends on the host's tz files.
package timeutil

import (
	"time"
	_ "time/tzdata" // embedded IANA database: no dependency on host zoneinfo
)

// SettingKey is the settings-table key holding the panel timezone.
const SettingKey = "panel_timezone"

// DefaultZone is the panel timezone used when none (or an invalid one) is set.
const DefaultZone = "UTC"

// Now returns the current time as Unix seconds — the panel's storage unit for
// every event timestamp.
func Now() int64 { return time.Now().Unix() }

// ValidZone reports whether name is a usable IANA timezone identifier. "" and
// "Local" are rejected: both mean "whatever the host is set to", which is
// exactly the dependency the panel timezone exists to remove.
func ValidZone(name string) bool {
	if name == "" || name == "Local" {
		return false
	}
	_, err := time.LoadLocation(name)
	return err == nil
}

// LoadZone resolves a panel timezone setting, falling back to UTC when it is
// missing or invalid so a bad value can never break period calculations.
func LoadZone(name string) *time.Location {
	if !ValidZone(name) {
		return time.UTC
	}
	loc, err := time.LoadLocation(name)
	if err != nil {
		return time.UTC
	}
	return loc
}

// Period is a traffic-report window ("today", "week", "15d", "month", "60d",
// "90d", "current", or unbounded). Cutoff is the inclusive lower bound in Unix seconds; it is only
// meaningful when Bounded is true.
type Period struct {
	Kind    string
	Cutoff  int64
	Bounded bool
}

// PeriodFor resolves a filter name into a Period evaluated at now in loc.
//
// "today" starts at local midnight in the panel timezone, so the boundary
// follows the admin's calendar day rather than the server's. "week", "15d",
// "month", "60d" and "90d" are calendar-relative (AddDate in loc), which keeps them correct
// across DST transitions. The result is always an absolute instant, so stored
// data is compared without any timezone interpretation.
func PeriodFor(filter string, loc *time.Location, now time.Time) Period {
	if loc == nil {
		loc = time.UTC
	}
	local := now.In(loc)
	switch filter {
	case "today":
		y, m, d := local.Date()
		return Period{Kind: "today", Cutoff: time.Date(y, m, d, 0, 0, 0, 0, loc).Unix(), Bounded: true}
	case "week":
		return Period{Kind: "week", Cutoff: local.AddDate(0, 0, -7).Unix(), Bounded: true}
	case "15d":
		return Period{Kind: "15d", Cutoff: local.AddDate(0, 0, -15).Unix(), Bounded: true}
	case "month":
		return Period{Kind: "month", Cutoff: local.AddDate(0, -1, 0).Unix(), Bounded: true}
	case "60d":
		return Period{Kind: "60d", Cutoff: local.AddDate(0, 0, -60).Unix(), Bounded: true}
	case "90d":
		return Period{Kind: "90d", Cutoff: local.AddDate(0, 0, -90).Unix(), Bounded: true}
	case "current":
		return Period{Kind: "current"}
	default:
		return Period{}
	}
}
