package timeutil

import (
	"testing"
	"time"
)

func TestValidZone(t *testing.T) {
	for _, z := range []string{"UTC", "Asia/Tehran", "Europe/London", "Europe/Berlin"} {
		if !ValidZone(z) {
			t.Errorf("ValidZone(%q) = false, want true", z)
		}
	}
	for _, z := range []string{"", "Local", "Mars/Olympus", "../etc/passwd"} {
		if ValidZone(z) {
			t.Errorf("ValidZone(%q) = true, want false", z)
		}
	}
}

func TestLoadZoneFallsBackToUTC(t *testing.T) {
	if got := LoadZone("nope"); got != time.UTC {
		t.Errorf("LoadZone(invalid) = %v, want UTC", got)
	}
}

// "today" must begin at midnight in the panel timezone, independent of the
// process/OS timezone.
func TestPeriodTodayFollowsPanelZone(t *testing.T) {
	// 2026-06-01 22:00 UTC = 2026-06-02 01:30 in Tehran (UTC+3:30).
	now := time.Date(2026, 6, 1, 22, 0, 0, 0, time.UTC)

	tehran := LoadZone("Asia/Tehran")
	p := PeriodFor("today", tehran, now)
	want := time.Date(2026, 6, 2, 0, 0, 0, 0, tehran).Unix()
	if !p.Bounded || p.Cutoff != want {
		t.Errorf("Tehran today cutoff = %d, want %d", p.Cutoff, want)
	}

	p = PeriodFor("today", time.UTC, now)
	want = time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC).Unix()
	if p.Cutoff != want {
		t.Errorf("UTC today cutoff = %d, want %d", p.Cutoff, want)
	}
}

// Calendar periods across a DST change stay calendar-correct: one week before
// a London instant just after the spring-forward is the same wall-clock time.
func TestPeriodWeekAcrossDST(t *testing.T) {
	london := LoadZone("Europe/London")
	now := time.Date(2026, 3, 30, 12, 0, 0, 0, london) // BST (UTC+1)
	p := PeriodFor("week", london, now)
	want := time.Date(2026, 3, 23, 12, 0, 0, 0, london).Unix() // GMT (UTC+0)
	if p.Cutoff != want {
		t.Errorf("week cutoff = %d, want %d", p.Cutoff, want)
	}
}

func TestPeriodDayWindows(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	for filter, days := range map[string]int{"15d": 15, "60d": 60, "90d": 90} {
		p := PeriodFor(filter, time.UTC, now)
		want := now.AddDate(0, 0, -days).Unix()
		if !p.Bounded || p.Kind != filter || p.Cutoff != want {
			t.Errorf("%s = %+v, want bounded cutoff %d", filter, p, want)
		}
	}
}

func TestPeriodUnbounded(t *testing.T) {
	now := time.Now()
	if p := PeriodFor("all", time.UTC, now); p.Bounded || p.Kind != "" {
		t.Errorf("all = %+v, want unbounded", p)
	}
	if p := PeriodFor("current", time.UTC, now); p.Bounded || p.Kind != "current" {
		t.Errorf("current = %+v, want unbounded current", p)
	}
}
