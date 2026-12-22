package subpool

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"regexp"

	"github.com/looksmm/AxottleV2-engine/runtime/secretstore"
)

// ManagedGateway is bound to an exact registration. Only the addressed
// agent and the internal route resolver need the key, never the pool API.
type ManagedGateway struct {
	Project, Connection, Node, IP, Agent, Enrollment string
	Key                                              string `json:"-"`
	Active                                           bool
}

func (g ManagedGateway) String() string   { return "ManagedGateway(" + g.Node + ")" }
func (g ManagedGateway) GoString() string { return g.String() }

// A single encrypted snapshot lets the route resolver read all registrations
// with one indexed lookup. Neither keys nor registrations go into metadata.
const gatewaySecret = "secretstore:subscription:gateways:v1"

type storedGateway struct {
	ManagedGateway
	Secret string `json:"key"`
}

var (
	gatewayID         = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,128}$`)
	gatewayEnrollment = regexp.MustCompile(`^[a-zA-Z0-9_.:+-]{1,128}$`)
	gatewayKey        = regexp.MustCompile(`^[a-f0-9]{64}$`)
	errGatewayVault   = errors.New("gateway registry unavailable")
)

func (g ManagedGateway) validScope() bool {
	ip, err := netip.ParseAddr(g.IP)
	return err == nil && ip.Is4() && ip.IsGlobalUnicast() && !ip.IsPrivate() &&
		g.Node != "gateway" && gatewayID.MatchString(g.Project) && gatewayID.MatchString(g.Connection) &&
		gatewayID.MatchString(g.Node) && gatewayID.MatchString(g.Agent) && gatewayEnrollment.MatchString(g.Enrollment)
}

func (g ManagedGateway) sameScope(v ManagedGateway) bool {
	return g.Project == v.Project && g.Connection == v.Connection && g.Node == v.Node &&
		g.IP == v.IP && g.Agent == v.Agent && g.Enrollment == v.Enrollment
}

// ManagedGateways returns both pending and active registrations. Only active
// entries still matching the live inventory may be used for partner traffic.
func ManagedGateways(ctx context.Context, vault *secretstore.Service) ([]ManagedGateway, error) {
	if vault == nil {
		return nil, nil
	}
	raw, _, err := vault.Get(ctx, gatewaySecret)
	if errors.Is(err, secretstore.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	var records []storedGateway
	if json.Unmarshal(raw, &records) != nil || len(records) == 0 {
		return nil, errGatewayVault
	}
	nodes, ips, agents, keys := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	out := make([]ManagedGateway, len(records))
	for i, record := range records {
		g := record.ManagedGateway
		g.Key = record.Secret
		if !g.validScope() || !gatewayKey.MatchString(g.Key) || nodes[g.Node] || ips[g.IP] || agents[g.Agent] || keys[g.Key] {
			return nil, errGatewayVault
		}
		nodes[g.Node], ips[g.IP], agents[g.Agent], keys[g.Key] = true, true, true, true
		out[i] = g
	}
	return out, nil
}

func saveGateways(ctx context.Context, vault *secretstore.Service, rows []ManagedGateway) error {
	records := make([]storedGateway, len(rows))
	for i, g := range rows {
		records[i] = storedGateway{ManagedGateway: g, Secret: g.Key}
	}
	raw, err := json.Marshal(records)
	if err != nil {
		return errGatewayVault
	}
	defer clear(raw)
	return vault.Put(ctx, gatewaySecret, "subscription-gateways", raw, nil)
}

func lockGateways(ctx context.Context, tx *sql.Tx, vault *secretstore.Service) (*secretstore.Service, []ManagedGateway, error) {
	if tx == nil || vault == nil {
		return nil, nil, errGatewayVault
	}
	// Serialize even the first insert. Node and IP are unique across projects.
	var locked bool
	if err := tx.QueryRowContext(ctx, "SELECT pg_try_advisory_xact_lock(hashtextextended($1,'secrets'::regclass::oid::bigint))", gatewaySecret).Scan(&locked); err != nil {
		return nil, nil, err
	}
	if !locked {
		return nil, nil, ErrConflict
	}
	v := vault.WithTx(tx)
	rows, err := ManagedGateways(ctx, v)
	return v, rows, err
}

// PrepareGateway reserves one pending key. Retrying the same registration,
// even after activation, neither rotates its key nor changes its state.
func PrepareGateway(ctx context.Context, tx *sql.Tx, vault *secretstore.Service, want ManagedGateway) (ManagedGateway, error) {
	if !want.validScope() {
		return ManagedGateway{}, ErrConflict
	}
	v, rows, err := lockGateways(ctx, tx, vault)
	if err != nil {
		return ManagedGateway{}, err
	}
	for _, g := range rows {
		if g.sameScope(want) && (want.Key == "" || hmac.Equal([]byte(g.Key), []byte(want.Key))) {
			return g, nil
		}
		if g.Node == want.Node || g.IP == want.IP || g.Agent == want.Agent {
			return ManagedGateway{}, ErrConflict
		}
	}
	if want.Key != "" || want.Active {
		return ManagedGateway{}, ErrConflict
	}
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		return ManagedGateway{}, err
	}
	want.Key = hex.EncodeToString(key[:])
	clear(key[:])
	if err = saveGateways(ctx, v, append(rows, want)); err != nil {
		return ManagedGateway{}, err
	}
	return want, nil
}

// ActivateGateway accepts only the exact pending registration sent to the
// agent. A delayed or mismatched completion cannot activate a new binding.
func ActivateGateway(ctx context.Context, tx *sql.Tx, vault *secretstore.Service, want ManagedGateway) error {
	if !want.validScope() || !gatewayKey.MatchString(want.Key) {
		return ErrConflict
	}
	v, rows, err := lockGateways(ctx, tx, vault)
	if err != nil {
		return err
	}
	for i, g := range rows {
		if !g.sameScope(want) || !hmac.Equal([]byte(g.Key), []byte(want.Key)) {
			continue
		}
		if g.Active {
			return nil
		}
		rows[i].Active = true
		return saveGateways(ctx, v, rows)
	}
	return ErrConflict
}
