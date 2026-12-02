package main

// Race ①: a member that jumps over updates it has not received yet (here via
// its own registration response, or a heartbeat) must still stop accepting
// roots older than a revocation inside the skipped range.

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"satrev/vcer"
	"satrev/wire"
)

type fakeLeader struct {
	t          *testing.T
	key        ed25519.PrivateKey
	tree       *vcer.Tree
	seq        uint64
	lastRevoke uint64
	roots      map[uint64]wire.SignedRoot
}

func newFakeLeader(t *testing.T) (*fakeLeader, ed25519.PublicKey) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	return &fakeLeader{t: t, key: priv, tree: vcer.NewTree(), roots: map[uint64]wire.SignedRoot{}}, pub
}

func (l *fakeLeader) apply(leaf string, revoke bool, reason string) wire.SignedRoot {
	if revoke {
		l.tree.Revoke(leaf)
	} else {
		l.tree.Add(leaf)
	}
	l.seq++
	if reason == "revoke" || reason == "rotate-out" { // as smt-manager does
		l.lastRevoke = l.seq
	}
	r := wire.SignedRoot{Epoch: "e", Seq: l.seq, Root: l.tree.Root(), LastRevoke: l.lastRevoke, Time: time.Now().UnixMilli()}
	r.Sign(l.key)
	l.roots[l.seq] = r
	return r
}

func newCredential(t *testing.T, id string) *credential {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	u, _ := url.Parse(id)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "w"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), URIs: []*url.URL{u}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &credential{certs: []*x509.Certificate{c}, key: k}
}

// memberAt builds member M that has applied the Leader's updates up to r.
func memberAt(pub ed25519.PublicKey, l *fakeLeader, leaf string, upTo uint64) *node {
	n := &node{role: "workload", pub: pub, http: &http.Client{Timeout: time.Second}, logp: "test ",
		newCred: make(chan *credential, 1), revoked: map[string]string{}, lastLeader: time.Now()}
	n.leaf = leaf
	n.poi = l.tree.Path(leaf)
	for s := uint64(1); s <= upTo; s++ {
		n.setRootLocked(l.roots[s])
	}
	return n
}

func TestRegistrationJumpOverRevocation(t *testing.T) {
	l, pub := newFakeLeader(t)
	victim := vcer.Hash("agent5 workload SVID")
	oldCred := newCredential(t, "spiffe://example.org/nestedA/agent1/workload")
	oldLeaf := vcer.LeafHash(oldCred.certs[0].Raw)

	l.apply(victim, false, "register")  // #1
	l.apply(oldLeaf, false, "register") // #2
	m := memberAt(pub, l, oldLeaf, 2)
	m.cred = oldCred
	victimPoI := poiMsg{Epoch: "e", Seq: 2, Proof: l.tree.Path(victim)} // what agent5 will keep presenting
	if v := m.checkLocked(victim, victimPoI); !v.Accept {
		t.Fatalf("setup: victim should be accepted before revocation: %s", v.Reason)
	}

	// Updates #3-#5 happen while M's stream is behind (none delivered yet).
	l.apply(victim, true, "revoke") // #3
	newCred := newCredential(t, "spiffe://example.org/nestedA/agent1/workload")
	newLeaf := vcer.LeafHash(newCred.certs[0].Raw)
	l.apply(newLeaf, false, "register")  // #4
	l.apply(oldLeaf, true, "rotate-out") // #5

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(wire.ProofResponse{Leaf: newLeaf, Proof: l.tree.Path(newLeaf), Root: l.roots[5], Live: true})
	}))
	defer srv.Close()
	*manager = srv.URL

	if err := m.register(newCred); err != nil {
		t.Fatal(err)
	}
	if m.root.Seq != 5 {
		t.Fatalf("member should be at #5 after the registration response, at #%d", m.root.Seq)
	}
	// root #2 is still in the member's history and the victim's PoI rebuilds it ...
	if !vcer.Verify(l.roots[2].Root, victim, victimPoI.Proof) {
		t.Fatal("setup: victim PoI should rebuild root #2")
	}
	// ... but it is older than the revocation the member jumped over
	if v := m.checkLocked(victim, victimPoI); v.Accept {
		t.Fatalf("revoked certificate accepted after a registration jump over its revocation (floor %d): %s", m.floor, v.Reason)
	}
	if m.floor != 5 { // the revocation #3 and the rotation #5 both raise it
		t.Fatalf("floor = %d, want 5", m.floor)
	}

	// the skipped updates now arrive on the stream: ignored, floor stays
	for s := uint64(3); s <= 5; s++ {
		m.handle(wire.StreamMsg{Update: &wire.Update{Root: l.roots[s]}})
	}
	if v := m.checkLocked(victim, victimPoI); v.Accept || m.floor != 5 {
		t.Fatalf("after late stream delivery: accept=%v floor=%d", v.Accept, m.floor)
	}
	// the member's own new certificate verifies against its current root
	if !vcer.Verify(m.root.Root, m.leaf, m.poi) || m.leaf != newLeaf {
		t.Fatal("member's own PoI should verify for its new certificate")
	}
}

func TestHeartbeatAnnouncesMissedRevocation(t *testing.T) {
	l, pub := newFakeLeader(t)
	victim := vcer.Hash("agent5 workload SVID")
	mine := vcer.Hash("agent1 workload SVID")
	l.apply(victim, false, "register") // #1
	l.apply(mine, false, "register")   // #2
	m := memberAt(pub, l, mine, 2)
	victimPoI := poiMsg{Epoch: "e", Seq: 2, Proof: l.tree.Path(victim)}

	hb := l.apply(victim, true, "revoke") // #3, the update itself is lost
	*manager = "http://127.0.0.1:1"       // Leader unreachable: the resync fails
	m.handle(wire.StreamMsg{Heartbeat: &hb})

	if m.floor < 3 {
		t.Fatalf("floor = %d after a heartbeat announcing revocation #3", m.floor)
	}
	if v := m.checkLocked(victim, victimPoI); v.Accept {
		t.Fatalf("revoked certificate accepted although the heartbeat announced the revocation: %s", v.Reason)
	}
	if m.st.Resyncs != 1 {
		t.Fatalf("expected one resync attempt, got %d", m.st.Resyncs)
	}
}

func TestForgedLastRevokeIgnored(t *testing.T) {
	l, pub := newFakeLeader(t)
	mine := vcer.Hash("agent1 workload SVID")
	l.apply(mine, false, "register")
	m := memberAt(pub, l, mine, 1)
	hb := l.roots[1]
	hb.LastRevoke = 1000 // not signed by the Leader
	m.handle(wire.StreamMsg{Heartbeat: &hb})
	if m.floor != 0 {
		t.Fatalf("unsigned LastRevoke changed the floor to %d", m.floor)
	}
}
