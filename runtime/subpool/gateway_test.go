package subpool

import (
	"testing"
	"time"
)

func gatewayFixture() (GatewayTarget, Entry) {
	target := GatewayTarget{
		Project: "p", Connection: "c", Node: "sub", IP: "192.0.2.1",
		PrimaryDomain: "main.example.org", Ready: true, ValidPrimary: true,
		DefaultIP: "192.0.2.2",
	}
	draft := Entry{
		Project: target.Project, Connection: target.Connection, Node: target.Node, IP: target.IP,
		Domain: "draft.example.org", TXT: "first",
	}
	return target, draft
}

func TestGatewayPlan(t *testing.T) {
	target, draft := gatewayFixture()
	for _, tc := range []struct {
		name       string
		change     func(*GatewayTarget)
		registered bool
		reservable bool
		want       GatewayAction
	}{
		{"prepared SUB", func(*GatewayTarget) {}, false, true, GatewayInstall},
		{"offline agent", func(g *GatewayTarget) { g.Ready = false }, false, false, GatewayOffline},
		{"empty SUB", func(g *GatewayTarget) { g.PrimaryDomain = "" }, false, false, GatewayPrimaryRequired},
		{"bad primary", func(g *GatewayTarget) { g.ValidPrimary = false }, false, false, GatewayPrimaryRequired},
		{"default on SUB", func(g *GatewayTarget) { g.DefaultIP, g.PrimaryDomain = g.IP, "" }, true, true, GatewayReady},
		{"scoped", func(g *GatewayTarget) { g.GatewayIP = g.IP }, true, true, GatewayReady},
		{"offline scoped", func(g *GatewayTarget) { g.GatewayIP, g.Ready = g.IP, false }, true, false, GatewayOffline},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := target
			tc.change(&g)
			if g.Registered() != tc.registered || g.CanReserve(draft.IP) != tc.reservable {
				t.Fatal(g.Registered(), g.CanReserve(draft.IP))
			}
			if g.CanReserve("") || g.CanReserve("192.0.2.99") {
				t.Fatal("accepted a different destination")
			}
			if action := g.Plan(draft, draft); action != tc.want {
				t.Fatalf("got %q, want %q", action, tc.want)
			}
		})
	}
}

func TestGatewayPlanRejectsStaleDraft(t *testing.T) {
	g, original := gatewayFixture()
	for _, change := range []func(*Entry){
		func(e *Entry) { e.Project = "other" },
		func(e *Entry) { e.Connection = "other" },
		func(e *Entry) { e.Domain = "new.example.org" },
		func(e *Entry) { e.Node = "other" },
		func(e *Entry) { e.IP = "192.0.2.3" },
		func(e *Entry) { e.Initial = true },
		func(e *Entry) { e.TXT = "new" },
		func(e *Entry) { *e = Entry{} },
	} {
		changed := original
		change(&changed)
		if g.Plan(original, changed) != GatewayConflict || g.Plan(changed, original) != GatewayConflict {
			t.Fatal("stale draft accepted")
		}
	}
	for _, change := range []func(*GatewayTarget){
		func(t *GatewayTarget) { t.Project = "other" },
		func(t *GatewayTarget) { t.Connection = "other" },
		func(t *GatewayTarget) { t.Node = "other" },
		func(t *GatewayTarget) { t.IP = "192.0.2.3" },
		func(t *GatewayTarget) { t.PrimaryDomain = original.Domain },
		func(t *GatewayTarget) { t.GatewayIP = "192.0.2.3" },
		func(t *GatewayTarget) { t.GatewayIP, t.DefaultIP = "192.0.2.3", t.IP },
	} {
		stale := g
		change(&stale)
		if stale.Plan(original, original) != GatewayConflict || stale.Registered() {
			t.Fatal("unrelated inventory or stale gateway accepted")
		}
	}
}

func TestGatewayPlanAfterProvisioning(t *testing.T) {
	g, draft := gatewayFixture()
	observed := draft
	observed.CheckedAt, observed.VerifiedAt, observed.HTTPS = time.Now(), time.Now(), true
	if !observed.Ready() || g.Plan(draft, observed) != GatewayInstall {
		t.Fatal("an earlier DNS check must not imply a gateway is installed")
	}
	g.GatewayIP = g.IP
	if g.Plan(draft, observed) != GatewayReady || g.Plan(observed, observed) != GatewayReady {
		t.Fatal("a completed registration must not request another installation")
	}
	next, err := ReassignDraft(draft, g.Project, g.Connection, draft.Domain, "gateway", g.DefaultIP, "second")
	if err != nil {
		t.Fatal(err)
	}
	back, err := ReassignDraft(next, g.Project, g.Connection, draft.Domain, g.Node, g.IP, "third")
	if err != nil || g.Plan(draft, back) != GatewayConflict || g.Plan(back, back) != GatewayReady {
		t.Fatal("round-trip must invalidate old requests and retain the registered gateway", err)
	}
}

func TestSeparateGateway(t *testing.T) {
	g, draft := gatewayFixture()
	g = GatewayTarget{Project: g.Project, Connection: g.Connection, DefaultIP: g.DefaultIP}
	if !g.CanReserve(g.DefaultIP) || g.CanReserve("") || g.CanReserve(draft.IP) || g.Registered() {
		t.Fatal("invalid separate gateway selection")
	}
	g.Node, g.IP = "gateway", g.DefaultIP
	draft.Node, draft.IP = g.Node, g.IP
	if !g.Registered() || g.Plan(draft, draft) != GatewayReady {
		t.Fatal("separate gateway should not require an agent")
	}
	g.DefaultIP = "192.0.2.3"
	if g.Registered() || g.Plan(draft, draft) != GatewayConflict {
		t.Fatal("a stale gateway cannot trigger installation")
	}
}
