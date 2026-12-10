package sysinfo

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
)

// LogEntry is one journal record of a service unit, trimmed to what the
// panel's log viewer shows.
type LogEntry struct {
	Time     int64  `json:"time"`     // Unix seconds, like every timestamp the API returns
	Priority int    `json:"priority"` // syslog level: 0 emerg … 3 err, 4 warning … 7 debug
	Ident    string `json:"ident"`    // SYSLOG_IDENTIFIER, e.g. "openvpn", "wg-quick"
	Message  string `json:"message"`
}

// LogPriorities maps the panel's level filter onto journalctl's -p argument.
// "" (all levels) adds no filter.
var LogPriorities = map[string]string{
	"":        "",
	"warning": "warning",
	"err":     "err",
}

// ServiceLogs returns the last `lines` journal entries of a systemd unit,
// oldest first. priority must be a value of LogPriorities.
func ServiceLogs(ctx context.Context, unit string, lines int, priority string) ([]LogEntry, error) {
	args := []string{"-u", unit, "-n", strconv.Itoa(lines), "-o", "json", "--no-pager", "-q"}
	if p := LogPriorities[priority]; p != "" {
		args = append(args, "-p", p)
	}
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "journalctl", args...)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return nil, fmt.Errorf("journalctl: %w: %s", err, msg)
		}
		return nil, fmt.Errorf("journalctl: %w", err)
	}
	return parseJournalJSON(out), nil
}

// journalRecord holds the journalctl -o json fields used. Every value is a
// string, except MESSAGE, which journald emits as a byte array when the text
// is not valid UTF-8 (and as null when it is missing).
type journalRecord struct {
	Realtime string          `json:"__REALTIME_TIMESTAMP"`
	Priority string          `json:"PRIORITY"`
	Ident    string          `json:"SYSLOG_IDENTIFIER"`
	Comm     string          `json:"_COMM"`
	Message  json.RawMessage `json:"MESSAGE"`
}

func parseJournalJSON(out []byte) []LogEntry {
	entries := []LogEntry{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var rec journalRecord
		if err := json.Unmarshal(line, &rec); err != nil {
			continue
		}
		e := LogEntry{Priority: 6, Ident: rec.Ident, Message: decodeJournalMessage(rec.Message)}
		if e.Ident == "" {
			e.Ident = rec.Comm
		}
		if us, err := strconv.ParseInt(rec.Realtime, 10, 64); err == nil {
			e.Time = us / 1_000_000 // journald realtime is microseconds since the epoch
		}
		if p, err := strconv.Atoi(rec.Priority); err == nil {
			e.Priority = p
		}
		entries = append(entries, e)
	}
	return entries
}

func decodeJournalMessage(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s
	}
	var nums []int
	if err := json.Unmarshal(raw, &nums); err == nil {
		b := make([]byte, 0, len(nums))
		for _, n := range nums {
			b = append(b, byte(n))
		}
		return strings.ToValidUTF8(string(b), "�")
	}
	return ""
}
