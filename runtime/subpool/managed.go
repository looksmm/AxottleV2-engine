package subpool

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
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
	Key, PreviousSHA256                              string `json:"-"`
	Active                                           bool
}

func (g ManagedGateway) String() string   { return "ManagedGateway(" + g.Node + ")" }
func (g ManagedGateway) GoString() string { return g.String() }

// A single encrypted snapshot lets the route resolver read all registrations
// with one indexed lookup. Neither keys nor registrations go into metadata.
const gatewaySecret = "secretstore:subscription:gateways:v1"

type storedGateway struct {
	ManagedGateway
	Secret   string `json:"key"`
	Previous string `json:"previous,omitempty"`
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
		g.Key, g.PreviousSHA256 = record.Secret, record.Previous
		if g.PreviousSHA256 != "" && (g.Active || !gatewayKey.MatchString(g.PreviousSHA256)) {
			return nil, errGatewayVault
		}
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
		records[i] = storedGateway{ManagedGateway: g, Secret: g.Key, Previous: g.PreviousSHA256}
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
	return prepareGateway(ctx, tx, vault, want, false)
}

// ReconcileGateway is for an explicit operator installation. It can replace
// a stale registration only with the current inventory identity. Read-only
// pool queries and normal retries must never retire another gateway.
func ReconcileGateway(ctx context.Context, tx *sql.Tx, vault *secretstore.Service, want ManagedGateway) (ManagedGateway, error) {
	return prepareGateway(ctx, tx, vault, want, true)
}

// A disconnected agent still owns its gateway. Lock the matching rows until
// the encrypted snapshot and the associated task commit together.
func registered(ctx context.Context, tx *sql.Tx, g ManagedGateway, target bool) (bool, error) {
	var ok bool
	err := tx.QueryRowContext(ctx, `SELECT true FROM nodes n JOIN agents a ON a.node_id=n.id
 JOIN remnawave_connections c ON c.id=n.connection_id AND c.project_id=n.project_id
 WHERE n.id=$1 AND n.project_id=$2 AND n.connection_id=$3 AND n.ip=$4 AND a.id=$5
 AND extract(epoch from a.enrolled_at)::text=$6 AND n.status<>'removed'
 AND (NOT $7 OR (n.status='active' AND n.node_type='subscription' AND n.runtime_mode='subscription_page'
 AND n.management_mode='axottle_managed' AND a.role='node' AND a.status='online'))
 FOR SHARE OF n,a,c NOWAIT`, g.Node, g.Project, g.Connection, g.IP, g.Agent, g.Enrollment, target).Scan(&ok)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return ok, err
}

func prepareGateway(ctx context.Context, tx *sql.Tx, vault *secretstore.Service, want ManagedGateway, reconcile bool) (ManagedGateway, error) {
	if !want.validScope() || want.PreviousSHA256 != "" || reconcile && (want.Key != "" || want.Active) {
		return ManagedGateway{}, ErrConflict
	}
	v, rows, err := lockGateways(ctx, tx, vault)
	if err != nil {
		return ManagedGateway{}, err
	}
	if reconcile {
		if ok, err := registered(ctx, tx, want, true); err != nil {
			return ManagedGateway{}, err
		} else if !ok {
			return ManagedGateway{}, ErrConflict
		}
	}
	kept := rows[:0]
	for _, g := range rows {
		if g.sameScope(want) && (want.Key == "" || hmac.Equal([]byte(g.Key), []byte(want.Key))) {
			return g, nil
		}
		if g.Node != want.Node && g.IP != want.IP && g.Agent != want.Agent {
			kept = append(kept, g)
			continue
		}
		if !reconcile {
			return ManagedGateway{}, ErrConflict
		}
		if ok, err := registered(ctx, tx, g, false); err != nil {
			return ManagedGateway{}, err
		} else if ok {
			return ManagedGateway{}, ErrConflict
		}
		// Only a previously managed installation on the same host can be
		// rekeyed. Never give the new agent the old credential.
		if g.IP == want.IP {
			digest := sha256.Sum256([]byte(g.Key))
			want.PreviousSHA256 = hex.EncodeToString(digest[:])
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
	if err = saveGateways(ctx, v, append(kept, want)); err != nil {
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
		rows[i].PreviousSHA256 = ""
		return saveGateways(ctx, v, rows)
	}
	return ErrConflict
}
