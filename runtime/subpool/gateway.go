package subpool

// GatewayTarget describes one SUB in the current inventory. Ready refers to
// the agent and its delivery capability. ValidPrimary is the result of the
// server-domain validation shared with primary delivery. GatewayIP must be
// looked up by (Project, Connection, Node), never by address alone.
type GatewayTarget struct {
	Project, Connection, Node, IP string
	PrimaryDomain                 string
	Ready, ValidPrimary           bool
	DefaultIP, GatewayIP          string
}

// Registered concerns routing only. It does not assert that a container,
// public DNS or a certificate is healthy. A stale scoped registration must
// not silently become a registration with the legacy gateway.
func (t GatewayTarget) Registered() bool {
	if t.IP == "" {
		return false
	}
	if t.GatewayIP != "" {
		return t.Node != "" && t.Node != "gateway" && t.GatewayIP == t.IP
	}
	return t.IP == t.DefaultIP
}

// CanReserve allows a draft to select an existing SUB before provisioning
// its gateway, without taking over the SUB's primary domain.
func (t GatewayTarget) CanReserve(ip string) bool {
	if ip == "" {
		return false
	}
	if t.Node == "" || t.Node == "gateway" {
		// The separate gateway has no SUB inventory row.
		return ip == t.DefaultIP && (t.IP == "" || t.IP == ip)
	}
	return t.Ready && t.IP == ip && (ip == t.DefaultIP || t.ValidPrimary && t.PrimaryDomain != "")
}

type GatewayAction string

const (
	GatewayReady           GatewayAction = "ready"
	GatewayInstall         GatewayAction = "install"
	GatewayOffline         GatewayAction = "offline"
	GatewayPrimaryRequired GatewayAction = "primary_required"
	GatewayConflict        GatewayAction = "conflict"
)

// Plan checks a draft reservation against the current inventory. Before
// applying a plan, repeat it with the original snapshot and the result of
// Read(..., true) under the draft locks. TXT changes on each reassignment,
// including a round trip to the same SUB. DNS observations do not.
func (t GatewayTarget) Plan(expected, current Entry) GatewayAction {
	if t.Project == "" || t.Connection == "" || t.Node == "" || t.IP == "" ||
		current.Project != t.Project || current.Connection != t.Connection ||
		current.Node != t.Node || current.IP != t.IP || current.Domain == "" ||
		current.TXT == "" || current.Initial || current.Domain == t.PrimaryDomain ||
		expected.Project != current.Project || expected.Connection != current.Connection ||
		expected.Node != current.Node || expected.IP != current.IP ||
		expected.Domain != current.Domain || expected.TXT != current.TXT || expected.Initial ||
		t.GatewayIP != "" && !t.Registered() {
		return GatewayConflict
	}
	if t.Node == "gateway" {
		if !t.Registered() {
			return GatewayConflict
		}
		return GatewayReady
	}
	if !t.Ready {
		return GatewayOffline
	}
	if t.Registered() {
		return GatewayReady
	}
	if !t.CanReserve(current.IP) {
		return GatewayPrimaryRequired
	}
	return GatewayInstall
}
