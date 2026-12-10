package sysinfo

import "testing"

func TestParseJournalJSON(t *testing.T) {
	out := []byte(`{"__REALTIME_TIMESTAMP":"1733800000123456","PRIORITY":"6","SYSLOG_IDENTIFIER":"openvpn","MESSAGE":"Initialization Sequence Completed"}
{"__REALTIME_TIMESTAMP":"1733800001000000","PRIORITY":"3","_COMM":"wg-quick","MESSAGE":[104,105,255]}
not json
{"__REALTIME_TIMESTAMP":"1733800002000000","MESSAGE":null}
`)
	got := parseJournalJSON(out)
	if len(got) != 3 {
		t.Fatalf("want 3 entries, got %d: %+v", len(got), got)
	}
	if got[0].Time != 1733800000123 || got[0].Priority != 6 || got[0].Ident != "openvpn" ||
		got[0].Message != "Initialization Sequence Completed" {
		t.Errorf("entry 0: %+v", got[0])
	}
	if got[1].Priority != 3 || got[1].Ident != "wg-quick" || got[1].Message != "hi�" {
		t.Errorf("entry 1: %+v", got[1])
	}
	if got[2].Priority != 6 || got[2].Message != "" {
		t.Errorf("entry 2: %+v", got[2])
	}
}

func TestParseJournalJSONEmpty(t *testing.T) {
	if got := parseJournalJSON(nil); got == nil || len(got) != 0 {
		t.Errorf("want empty non-nil slice, got %#v", got)
	}
}
