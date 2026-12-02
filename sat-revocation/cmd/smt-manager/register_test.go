package main

// Race ②: a late or replayed registration of an older SVID must not rotate
// the identity's newer SVID out of the tree.

import (
	"bytes"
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
	"sync"
	"testing"
	"time"

	"satrev/vcer"
	"satrev/wire"
)

const testID = "spiffe://example.org/nestedA/agent1/workload"

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newTestCA(t *testing.T) *testCA {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return &testCA{cert: c, key: k, pool: pool}
}

type svid struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

var serial int64 = 100

func (ca *testCA) issue(t *testing.T, notBefore time.Time) svid {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	u, _ := url.Parse(testID)
	serial++
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: notBefore, NotAfter: time.Now().Add(30 * time.Minute),
		URIs: []*url.URL{u}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &k.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return svid{c, k}
}

func newTestManager(ca *testCA) *manager {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	return newManager(priv, "e", ca.pool, "spiffe://example.org/nestedA/", "spiffe://example.org/spire/agent/")
}

func (m *manager) register(t *testing.T, s svid, ca *testCA) int {
	now := time.Now().UnixMilli()
	d := wire.RegisterDigest(vcer.LeafHash(s.cert.Raw), now)
	sig, _ := ecdsa.SignASN1(rand.Reader, s.key, d[:])
	body, _ := json.Marshal(wire.RegisterRequest{Chain: [][]byte{s.cert.Raw, ca.cert.Raw}, TimeMs: now, Sig: sig})
	rec := httptest.NewRecorder()
	m.handleRegister(rec, httptest.NewRequest(http.MethodPost, "/v1/register", bytes.NewReader(body)))
	return rec.Code
}

func TestOlderSVIDCannotDisplaceNewer(t *testing.T) {
	ca := newTestCA(t)
	m := newTestManager(ca)
	base := time.Now().Add(-10 * time.Minute)
	a, b := ca.issue(t, base), ca.issue(t, base.Add(time.Minute))
	la, lb := vcer.LeafHash(a.cert.Raw), vcer.LeafHash(b.cert.Raw)

	if c := m.register(t, a, ca); c != http.StatusOK {
		t.Fatalf("register A: %d", c)
	}
	if c := m.register(t, b, ca); c != http.StatusOK {
		t.Fatalf("register B: %d", c)
	}
	if m.tree.Has(la) || !m.tree.Has(lb) || m.seq != 3 {
		t.Fatalf("after rotation: A live=%v B live=%v seq=%d", m.tree.Has(la), m.tree.Has(lb), m.seq)
	}
	// the rotated-out SVID (key still valid) comes back
	if c := m.register(t, a, ca); c != http.StatusConflict {
		t.Fatalf("re-registering the rotated-out SVID: got %d, want 409", c)
	}
	if m.tree.Has(la) || !m.tree.Has(lb) || m.current[testID] != lb || m.seq != 3 {
		t.Fatalf("older SVID changed the tree: A live=%v B live=%v seq=%d", m.tree.Has(la), m.tree.Has(lb), m.seq)
	}
	// a duplicate registration of the current SVID is a harmless no-op
	if c := m.register(t, b, ca); c != http.StatusOK || m.seq != 3 {
		t.Fatalf("duplicate registration: code %d seq %d", c, m.seq)
	}
	// an older SVID that was never registered is refused too
	old := ca.issue(t, base.Add(-time.Minute))
	if c := m.register(t, old, ca); c != http.StatusConflict {
		t.Fatalf("never-registered older SVID: got %d, want 409", c)
	}
}

// The two registrations race; whichever arrives first, the newer SVID ends up
// as the identity's only live leaf.
func TestConcurrentRegistrationOrder(t *testing.T) {
	ca := newTestCA(t)
	base := time.Now().Add(-10 * time.Minute)
	for i := 0; i < 50; i++ {
		m := newTestManager(ca)
		a, b := ca.issue(t, base), ca.issue(t, base.Add(time.Minute))
		var wg sync.WaitGroup
		for _, s := range []svid{a, b} {
			wg.Add(1)
			go func(s svid) { defer wg.Done(); m.register(t, s, ca) }(s)
		}
		wg.Wait()
		la, lb := vcer.LeafHash(a.cert.Raw), vcer.LeafHash(b.cert.Raw)
		if m.tree.Has(la) || !m.tree.Has(lb) || m.tree.Len() != 1 || m.current[testID] != lb {
			t.Fatalf("round %d: A live=%v B live=%v leaves=%d", i, m.tree.Has(la), m.tree.Has(lb), m.tree.Len())
		}
	}
}

// Revocations and registrations from many goroutines: every update gets a
// unique consecutive seq (broadcast in that order) and every root's signed
// LastRevoke points at the newest revoke update before it.
func TestConcurrentUpdatesAreTotallyOrdered(t *testing.T) {
	ca := newTestCA(t)
	m := newTestManager(ca)
	ch := make(chan wire.Update, 1000)
	m.subs[ch] = struct{}{}
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 10; i++ {
				leaf := vcer.Hash(time.Now().String() + string(rune('a'+g)) + string(rune('a'+i)))
				m.mu.Lock()
				info := &wire.LeafInfo{Leaf: leaf, SpiffeID: "x", NotAfter: time.Now().Add(time.Hour)}
				m.live[leaf] = info
				m.applyLocked(vcer.Op{Leaf: leaf}, info, "register")
				m.mu.Unlock()
				if i%3 == 0 {
					body, _ := json.Marshal(wire.RevokeRequest{Leaf: leaf})
					m.handleRevoke(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1/revoke", bytes.NewReader(body)))
				}
			}
		}(g)
	}
	wg.Wait()
	close(ch)
	var last, lastRevoke uint64
	for u := range ch {
		if u.Root.Seq != last+1 {
			t.Fatalf("seq %d after %d", u.Root.Seq, last)
		}
		last = u.Root.Seq
		if u.Reason == "revoke" {
			lastRevoke = u.Root.Seq
		}
		if u.Root.LastRevoke != lastRevoke {
			t.Fatalf("update #%d carries LastRevoke %d, want %d", u.Root.Seq, u.Root.LastRevoke, lastRevoke)
		}
	}
	if last != m.seq || last != 8*10+8*4 { // 10 registrations and 4 revocations per goroutine
		t.Fatalf("got %d updates, Leader at #%d", last, m.seq)
	}
}
