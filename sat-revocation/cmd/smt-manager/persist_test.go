package main

// 發現問題.md items 2 and 4 on the Leader side: the state survives a restart,
// and a rotation raises the signed floor (LastRevoke).

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"satrev/vcer"
	"satrev/wire"
)

func TestStateSurvivesRestart(t *testing.T) {
	ca := newTestCA(t)
	m := newTestManager(ca)
	m.statePath = filepath.Join(t.TempDir(), "state.json")
	base := time.Now().Add(-10 * time.Minute)
	a, b := ca.issue(t, base), ca.issue(t, base.Add(time.Minute))
	if c := m.register(t, a, ca); c != http.StatusOK {
		t.Fatalf("register a: %d", c)
	}
	// certificate-level revocation of a; b (same identity) registers
	leafA := vcer.LeafHash(a.cert.Raw)
	m.mu.Lock()
	m.revokeLeafLocked(leafA, "test")
	m.mu.Unlock()
	if c := m.register(t, b, ca); c != http.StatusOK {
		t.Fatalf("register b: %d", c)
	}
	// identity revocation of another ID with no live leaf
	body, _ := json.Marshal(wire.RevokeRequest{SpiffeID: "spiffe://example.org/nestedA/agent9/workload"})
	m.handleRevoke(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1/revoke", bytes.NewReader(body)))
	before := m.root

	// "restart": a fresh manager with the same key loads the file
	m2 := newManager(m.key, "other", ca.pool, m.prefix, m.agentPrefix)
	what, err := m2.loadState(m.statePath)
	if err != nil || what == "" {
		t.Fatalf("loadState: %q %v", what, err)
	}
	if m2.epoch != before.Epoch || m2.seq != before.Seq || m2.root.Root != before.Root || m2.lastRevoke != before.LastRevoke {
		t.Fatalf("restored root %+v, want %+v", m2.root, before)
	}
	if _, ok := m2.revokedLeaves[leafA]; !ok {
		t.Fatal("certificate-level revocation lost")
	}
	if _, ok := m2.revokedIDs["spiffe://example.org/nestedA/agent9/workload"]; !ok {
		t.Fatal("identity revocation lost")
	}
	// the revoked certificate cannot register again after the restart
	if c := m2.register(t, a, ca); c == http.StatusOK {
		t.Fatal("revoked certificate registered again after a restart")
	}
	// a member behind the restored seq is told to resync
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/v1/updates?since=1&epoch="+before.Epoch, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	m2.handleUpdates(rec, req.WithContext(ctx))
	var msg wire.StreamMsg
	json.NewDecoder(rec.Body).Decode(&msg)
	if !msg.Resync {
		t.Fatalf("member behind a restored Leader not told to resync: %s", rec.Body.String())
	}

	// a file from another Leader key is ignored
	m3 := newTestManager(ca)
	if what, err := m3.loadState(m.statePath); err != nil || what != "" {
		t.Fatalf("state of another key loaded: %q %v", what, err)
	}
}

func TestRotationRaisesFloor(t *testing.T) {
	ca := newTestCA(t)
	m := newTestManager(ca)
	base := time.Now().Add(-10 * time.Minute)
	a, b := ca.issue(t, base), ca.issue(t, base.Add(time.Minute))
	m.register(t, a, ca)
	m.register(t, b, ca) // register b (#2), rotate-out a (#3)
	if m.seq != 3 || m.lastRevoke != 3 || m.root.LastRevoke != 3 {
		t.Fatalf("seq %d lastRevoke %d (signed %d), want 3/3", m.seq, m.lastRevoke, m.root.LastRevoke)
	}
}
