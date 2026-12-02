package main

// SPIRE <-> tree synchronisation, against a fake spire-server CLI and a
// temporary server log file in SPIRE's JSON format.

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"satrev/vcer"
	"satrev/wire"
)

const (
	agentA = "spiffe://example.org/spire/agent/x509pop/aaaa"
	agentB = "spiffe://example.org/spire/agent/x509pop/bbbb"
	wlA    = "spiffe://example.org/nestedA/agent1/workload"
	wlB    = "spiffe://example.org/nestedA/agent2/workload"
)

type fakeAgent struct {
	id     string
	banned bool
	serial string // decimal
}

type fakeEntry struct {
	id, spiffeID, parentID string
	selectors              []string
	ttl                    int64
	revision               int64
}

// fakeSpire mimics the spire-server CLI's JSON output and records calls.
type fakeSpire struct {
	mu      sync.Mutex
	agents  map[string]*fakeAgent
	entries map[string]*fakeEntry
	calls   []string
	nextID  int
}

func newFakeSpire() *fakeSpire {
	return &fakeSpire{agents: map[string]*fakeAgent{
		agentA: {id: agentA, serial: "1001"}, agentB: {id: agentB, serial: "1002"}},
		entries: map[string]*fakeEntry{
			"E1": {id: "E1", spiffeID: wlA, parentID: agentA, selectors: []string{"unix:uid:1001"}, ttl: 900},
			"E2": {id: "E2", spiffeID: wlB, parentID: agentB, selectors: []string{"unix:uid:1001"}, ttl: 900}}}
}

func splitID(id string) map[string]string {
	rest := strings.TrimPrefix(id, "spiffe://")
	i := strings.Index(rest, "/")
	return map[string]string{"trust_domain": rest[:i], "path": rest[i:]}
}

func (f *fakeSpire) cli(args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, strings.Join(args, " "))
	flag := func(name string) string {
		for i := 0; i+1 < len(args); i++ {
			if args[i] == name {
				return args[i+1]
			}
		}
		return ""
	}
	switch args[0] + " " + args[1] {
	case "agent list":
		var out []map[string]any
		for _, a := range f.agents {
			out = append(out, map[string]any{"id": splitID(a.id), "banned": a.banned,
				"x509svid_serial_number": a.serial, "x509svid_expires_at": fmt.Sprint(time.Now().Add(time.Hour).Unix())})
		}
		return json.Marshal(map[string]any{"agents": out})
	case "entry show":
		var out []map[string]any
		for _, e := range f.entries {
			var sels []map[string]string
			for _, s := range e.selectors {
				p := strings.SplitN(s, ":", 2)
				sels = append(sels, map[string]string{"type": p[0], "value": p[1]})
			}
			out = append(out, map[string]any{"id": e.id, "spiffe_id": splitID(e.spiffeID), "parent_id": splitID(e.parentID),
				"selectors": sels, "x509_svid_ttl": e.ttl, "revision_number": fmt.Sprint(e.revision)})
		}
		return json.Marshal(map[string]any{"entries": out})
	case "agent ban":
		f.agents[flag("-spiffeID")].banned = true
	case "agent evict":
		delete(f.agents, flag("-spiffeID"))
	case "entry delete":
		delete(f.entries, flag("-entryID"))
	case "entry create":
		f.nextID++
		id := fmt.Sprintf("N%d", f.nextID)
		e := &fakeEntry{id: id, spiffeID: flag("-spiffeID"), parentID: flag("-parentID")}
		for i := 0; i+1 < len(args); i++ {
			if args[i] == "-selector" {
				e.selectors = append(e.selectors, args[i+1])
			}
		}
		fmt.Sscan(flag("-x509SVIDTTL"), &e.ttl)
		f.entries[id] = e
	}
	return []byte("{}"), nil
}

func (f *fakeSpire) called(prefix string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

type syncFixture struct {
	t    *testing.T
	m    *manager
	s    *spireSync
	f    *fakeSpire
	logf string
}

func newSyncFixture(t *testing.T) *syncFixture {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	m := newManager(priv, "e", nil, "spiffe://example.org/nestedA/", "spiffe://example.org/spire/agent/")
	f := newFakeSpire()
	logf := filepath.Join(t.TempDir(), "server.log")
	os.WriteFile(logf, nil, 0644)
	m.spire = newSpireSync(m, f.cli, logf, 0)
	m.spire.started = time.Now().Add(-time.Minute)
	if err := m.spire.refresh(); err != nil {
		t.Fatal(err)
	}
	return &syncFixture{t: t, m: m, s: m.spire, f: f, logf: logf}
}

// log appends one SPIRE JSON log line.
func (x *syncFixture) log(fields map[string]any) {
	if _, ok := fields["time"]; !ok {
		fields["time"] = time.Now().UTC().Format(time.RFC3339)
	}
	b, _ := json.Marshal(fields)
	fh, _ := os.OpenFile(x.logf, os.O_APPEND|os.O_WRONLY, 0)
	fh.Write(append(b, '\n'))
	fh.Close()
}

func (x *syncFixture) audit(method string, fields map[string]any) {
	fields["type"], fields["msg"], fields["method"], fields["status"] = "audit", "API accessed", method, "success"
	x.log(fields)
}

func (x *syncFixture) signed(serial *big.Int, id, entry, agent string, rev int, at time.Time) {
	x.log(map[string]any{"msg": "Signed X509 SVID", "method": "BatchNewX509SVID", "level": "debug",
		"serial_num": serial.String(), "spiffe_id": id, "entry_id": entry, "caller_id": agent, "revision_number": rev,
		"expiration": at.Add(15 * time.Minute).UTC().Format(time.RFC3339), "time": at.UTC().Format(time.RFC3339)})
}

// addLeaf puts a registered leaf in the tree (as handleRegister would).
func (x *syncFixture) addLeaf(name string, info wire.LeafInfo) string {
	leaf := vcer.Hash(name)
	info.Leaf, info.NotAfter = leaf, time.Now().Add(time.Hour)
	if info.Registered.IsZero() {
		info.Registered = time.Now().Add(-30 * time.Second)
	}
	x.m.mu.Lock()
	x.m.live[leaf] = &info
	x.m.applyLocked(vcer.Op{Leaf: leaf}, &info, "register")
	x.m.mu.Unlock()
	return leaf
}

func (x *syncFixture) live(leaf string) bool {
	x.m.mu.Lock()
	defer x.m.mu.Unlock()
	_, ok := x.m.live[leaf]
	return ok && x.m.tree.Has(leaf)
}

func (x *syncFixture) why(leaf string) string {
	x.m.mu.Lock()
	defer x.m.mu.Unlock()
	if i := x.m.revokedLeaves[leaf]; i != nil {
		return i.RevokedWhy
	}
	return ""
}

func (x *syncFixture) leaves() (agA, wA, agB, wB string) {
	agA = x.addLeaf("agentA", wire.LeafInfo{Kind: "agent", SpiffeID: agentA})
	wA = x.addLeaf("wlA", wire.LeafInfo{Kind: "workload", SpiffeID: wlA, EntryID: "E1", AgentID: agentA})
	agB = x.addLeaf("agentB", wire.LeafInfo{Kind: "agent", SpiffeID: agentB})
	wB = x.addLeaf("wlB", wire.LeafInfo{Kind: "workload", SpiffeID: wlB, EntryID: "E2", AgentID: agentB})
	return
}

func TestSpireEntryDeleteRevokesImmediately(t *testing.T) {
	x := newSyncFixture(t)
	agA, wA, agB, wB := x.leaves()
	before := x.m.lastRevoke
	x.audit("BatchDeleteEntry", map[string]any{"entry_id": "E2"})
	x.s.followOnce()
	if x.live(wB) || !x.live(wA) || !x.live(agA) || !x.live(agB) {
		t.Fatalf("entry E2 deleted: wB live=%v (want false), others live=%v %v %v", x.live(wB), x.live(wA), x.live(agA), x.live(agB))
	}
	if w := x.why(wB); w != "SPIRE: registration entry deleted" {
		t.Fatalf("reason %q", w)
	}
	if x.m.lastRevoke == before {
		t.Fatal("a SPIRE-side revocation must be a 'revoke' update (raises members' floor)")
	}
}

func TestSpireBanRevokesAgentAndItsWorkloads(t *testing.T) {
	x := newSyncFixture(t)
	agA, wA, agB, wB := x.leaves()
	x.audit("BanAgent", map[string]any{"spiffe_id": agentA})
	x.s.followOnce()
	if x.live(agA) || x.live(wA) || !x.live(agB) || !x.live(wB) {
		t.Fatalf("ban agentA: agA=%v wA=%v (want false) agB=%v wB=%v", x.live(agA), x.live(wA), x.live(agB), x.live(wB))
	}
	x.m.mu.Lock()
	_, code, why := x.s.admitLocked("agent", agentA, "X")
	x.m.mu.Unlock()
	if code != 403 {
		t.Fatalf("banned agent admitted (%d %s)", code, why)
	}
}

func TestSpireEvictRevokesAgentOnly(t *testing.T) {
	x := newSyncFixture(t)
	agA, wA, _, _ := x.leaves()
	x.audit("DeleteAgent", map[string]any{"spiffe_id": agentA})
	x.s.followOnce()
	if x.live(agA) || !x.live(wA) {
		t.Fatalf("evict agentA: agent leaf live=%v (want false), its workload live=%v (want true)", x.live(agA), x.live(wA))
	}
}

func TestSpireEntryUpdateRevokes(t *testing.T) {
	x := newSyncFixture(t)
	_, wA, _, wB := x.leaves()
	x.audit("BatchUpdateEntry", map[string]any{"entry_id": "E1", "spiffe_id": wlA})
	x.s.followOnce()
	if x.live(wA) || !x.live(wB) || x.why(wA) != "SPIRE: registration entry changed" {
		t.Fatalf("entry E1 updated: wA live=%v why=%q", x.live(wA), x.why(wA))
	}
}

func TestSpireHistoryIsNotReplayed(t *testing.T) {
	x := newSyncFixture(t)
	_, _, _, wB := x.leaves()
	x.audit("BatchDeleteEntry", map[string]any{"entry_id": "E2", "time": time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)})
	x.s.followOnce()
	if !x.live(wB) {
		t.Fatal("an audit line from before smt-manager started revoked a leaf")
	}
}

func TestSpireReconcileCatchesMissedEvents(t *testing.T) {
	x := newSyncFixture(t)
	agA, wA, agB, wB := x.leaves()
	// changes made while the log was not followed
	x.f.mu.Lock()
	delete(x.f.agents, agentB)     // evicted
	x.f.entries["E1"].revision = 3 // entry changed
	x.f.mu.Unlock()
	x.s.refresh()
	if x.live(agB) || x.live(wA) || !x.live(agA) || !x.live(wB) {
		t.Fatalf("reconcile: agB=%v wA=%v (want false) agA=%v wB=%v", x.live(agB), x.live(wA), x.live(agA), x.live(wB))
	}
	// a leaf registered after the snapshot started is left alone
	late := x.addLeaf("late", wire.LeafInfo{Kind: "agent", SpiffeID: agentB, Registered: time.Now().Add(time.Minute)})
	x.s.refresh()
	if !x.live(late) {
		t.Fatal("leaf registered after the snapshot was revoked")
	}
}

func TestSpireAdmission(t *testing.T) {
	x := newSyncFixture(t)
	s1 := big.NewInt(77)
	x.signed(s1, wlA, "E1", agentA, 0, time.Now())
	x.s.followOnce()
	hex1 := fmt.Sprintf("%032X", s1)
	admit := func(kind, id, serial string) (issuance, int, string) {
		x.s.prepare(kind, id, serial)
		x.m.mu.Lock()
		defer x.m.mu.Unlock()
		return x.s.admitLocked(kind, id, serial)
	}
	iss, code, why := admit("workload", wlA, hex1)
	if code != 0 || iss.EntryID != "E1" || iss.AgentID != agentA {
		t.Fatalf("issued SVID refused: %d %s %+v", code, why, iss)
	}
	if _, code, _ = admit("agent", agentA, "X"); code != 0 {
		t.Fatal("attested agent refused")
	}
	if _, code, _ = admit("agent", "spiffe://example.org/spire/agent/x509pop/zzzz", "X"); code != 403 {
		t.Fatal("unknown agent admitted")
	}
	// entry changed after issuance
	x.f.mu.Lock()
	x.f.entries["E1"].revision = 1
	x.f.mu.Unlock()
	x.s.refresh()
	if _, code, why = admit("workload", wlA, hex1); code != 403 {
		t.Fatalf("SVID of a changed entry admitted (%d %s)", code, why)
	}
	// entry deleted
	x.f.mu.Lock()
	delete(x.f.entries, "E1")
	x.f.mu.Unlock()
	x.s.refresh()
	if _, code, why = admit("workload", wlA, hex1); code != 403 || !strings.Contains(why, "deleted") {
		t.Fatalf("SVID of a deleted entry admitted (%d %s)", code, why)
	}
	// serial not in the log: falls back to the identity having an entry
	if _, code, _ = admit("workload", wlB, "UNKNOWN"); code != 0 {
		t.Fatal("fallback refused an identity that has an entry")
	}
	if _, code, _ = admit("workload", wlA, "UNKNOWN"); code != 403 {
		t.Fatal("fallback admitted an identity without an entry")
	}
}

func TestSpireNotReadyIsRetryable(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	m := newManager(priv, "e", nil, "spiffe://example.org/nestedA/", "spiffe://example.org/spire/agent/")
	m.spire = newSpireSync(m, func(...string) ([]byte, error) { return nil, fmt.Errorf("socket not there") }, "", 0)
	m.mu.Lock()
	_, code, _ := m.spire.admitLocked("agent", agentA, "X")
	m.mu.Unlock()
	if code != 503 {
		t.Fatalf("no SPIRE snapshot: got %d, want 503", code)
	}
}

func TestTreeRevocationDrivesSPIRE(t *testing.T) {
	x := newSyncFixture(t)
	x.f.mu.Lock()
	x.f.entries["E3"] = &fakeEntry{id: "E3", spiffeID: wlA, parentID: agentB, selectors: []string{"unix:uid:1001", "unix:gid:5"}, ttl: 120}
	x.f.mu.Unlock()
	if err := x.s.revokeIdentity(wlA); err != nil {
		t.Fatal(err)
	}
	if !x.f.called("entry delete -entryID E1") || !x.f.called("entry delete -entryID E3") {
		t.Fatalf("workload identity revocation must remove its entries: %v", x.f.calls)
	}
	if err := x.s.unrevokeIdentity(wlA); err != nil {
		t.Fatal(err)
	}
	if !x.f.called("entry create -parentID " + agentB + " -spiffeID " + wlA + " -selector unix:uid:1001 -selector unix:gid:5 -x509SVIDTTL 120") {
		t.Fatalf("unrevoke must recreate the removed entries: %v", x.f.calls)
	}
	x.s.refresh()
	x.m.mu.Lock()
	ok := hasEntry(x.s.snap, wlA)
	x.m.mu.Unlock()
	if !ok {
		t.Fatal("entry not back after unrevoke")
	}
	if err := x.s.revokeIdentity(agentA); err != nil || !x.f.called("agent ban -spiffeID "+agentA) {
		t.Fatalf("agent identity revocation must ban it in SPIRE: %v %v", err, x.f.calls)
	}
	if err := x.s.unrevokeIdentity(agentA); err != nil || !x.f.called("agent evict -spiffeID "+agentA) {
		t.Fatalf("agent unrevoke must evict (unban) it in SPIRE: %v %v", err, x.f.calls)
	}
}

func TestSpireUnregisteredIssuance(t *testing.T) {
	x := newSyncFixture(t)
	s := big.NewInt(4242)
	x.signed(s, wlB, "E2", agentB, 0, time.Now().Add(-time.Minute))
	x.s.followOnce()
	x.s.refresh()
	x.m.mu.Lock()
	st := x.m.stateLocked().Spire
	x.m.mu.Unlock()
	var found bool
	for _, u := range st.Unregistered {
		if u.Serial == fmt.Sprintf("%032X", s) && u.Kind == "workload" && u.EntryID == "E2" {
			found = true
		}
	}
	if !found {
		t.Fatalf("issued but unregistered workload SVID not listed: %+v", st.Unregistered)
	}
	x.m.mu.Lock()
	x.m.registered[fmt.Sprintf("%032X", s)] = time.Now().Add(time.Hour)
	st = x.m.stateLocked().Spire
	x.m.mu.Unlock()
	for _, u := range st.Unregistered {
		if u.Serial == fmt.Sprintf("%032X", s) {
			t.Fatal("registered SVID still listed as unregistered")
		}
	}
}

func TestSpireLogTruncation(t *testing.T) {
	x := newSyncFixture(t)
	x.s.logMax = 200
	for i := 0; i < 5; i++ {
		x.audit("GetAuthorizedEntries", map[string]any{"caller_id": agentA}) // noise
	}
	x.s.followOnce() // consume
	x.s.followOnce() // all consumed and over the limit: truncate
	if fi, _ := os.Stat(x.logf); fi.Size() != 0 {
		t.Fatalf("log not truncated (%d bytes)", fi.Size())
	}
	_, _, _, wB := x.leaves()
	x.audit("BatchDeleteEntry", map[string]any{"entry_id": "E2"})
	x.s.followOnce()
	if x.live(wB) {
		t.Fatal("event written after truncation was missed")
	}
}
