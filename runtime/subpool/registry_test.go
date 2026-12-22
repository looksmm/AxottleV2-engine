package subpool

import (
	"encoding/json"
	"testing"
	"time"
)

func TestReassignDraft(t *testing.T) {
	now := time.Now()
	old := Entry{Project: "p", Connection: "c", Domain: "d.example.org", Node: "old", IP: "192.0.2.1", TXT: "prior", VerifiedAt: now, CheckedAt: now, HTTPS: true}
	for _, before := range []Entry{{}, old} {
		got, err := ReassignDraft(before, "p", "c", old.Domain, "next", "192.0.2.2", "new")
		if err != nil || got.HTTPS || got.Ready() || !got.CheckedAt.IsZero() || got.TXT != "new" || got.Initial {
			t.Fatal(got, err)
		}
	}
	for _, change := range []func(*Entry){
		func(e *Entry) { e.Project = "elsewhere" }, func(e *Entry) { e.Connection = "other" }, func(e *Entry) { e.Domain = "d.example.net" },
		func(e *Entry) { e.Node = "next" }, func(e *Entry) { e.IP = "192.0.2.2" }, func(e *Entry) { e.Initial = true }, func(e *Entry) { e.TXT = "new" },
	} {
		e := old
		change(&e)
		if _, err := ReassignDraft(e, "p", "c", old.Domain, "next", "192.0.2.2", "new"); err != ErrConflict {
			t.Fatal(e, err)
		}
	}
	raw, _ := json.Marshal(old)
	if _, err := decode(Key("other.example.org"), raw); err == nil {
		t.Fatal("mismatched assignment")
	}
	if _, err := decode(Key(old.Domain), raw); err != nil {
		t.Fatal(err)
	}
}
