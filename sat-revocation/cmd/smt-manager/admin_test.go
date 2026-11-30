package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"satrev/vcer"
	"satrev/wire"
)

func testManager() *manager {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	return newManager(priv, "e", nil, "spiffe://example.org/nestedA/", "spiffe://example.org/spire/agent/")
}

func addTestLeaf(m *manager, name, id string) string {
	leaf := vcer.Hash(name)
	info := &wire.LeafInfo{Leaf: leaf, Kind: "workload", SpiffeID: id, NotAfter: time.Now().Add(time.Hour)}
	m.mu.Lock()
	m.live[leaf] = info
	m.applyLocked(vcer.Op{Leaf: leaf}, info, "register")
	m.mu.Unlock()
	return leaf
}

// The ISL-facing member API must not offer revoke or unrevoke at all.
func TestMemberAPICannotRevoke(t *testing.T) {
	m := testManager()
	leaf := addTestLeaf(m, "w", wlA)
	srv := httptest.NewServer(m.memberMux())
	defer srv.Close()
	for _, path := range []string{"/v1/revoke", "/v1/unrevoke"} {
		for _, req := range []wire.RevokeRequest{{Leaf: leaf}, {SpiffeID: wlA}} {
			body, _ := json.Marshal(req)
			resp, err := http.Post(srv.URL+path, "application/json", bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusNotFound {
				t.Fatalf("member API %s %+v: HTTP %d, want 404", path, req, resp.StatusCode)
			}
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.tree.Has(leaf) || len(m.revokedIDs) != 0 {
		t.Fatal("a member API call changed the revocation state")
	}
}

// The admin API lives on an owner-only unix socket and works through the
// smt-manager admin client.
func TestAdminSocketRevokeUnrevoke(t *testing.T) {
	dir, err := os.MkdirTemp("", "adm") // short path: unix socket names are limited
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "admin", "admin.sock")
	ln, err := listenAdmin(sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if fi, _ := os.Stat(sock); fi.Mode().Perm() != 0600 {
		t.Fatalf("admin socket mode %v, want 0600", fi.Mode().Perm())
	}
	if fi, _ := os.Stat(filepath.Dir(sock)); fi.Mode().Perm() != 0700 {
		t.Fatalf("admin socket directory mode %v, want 0700", fi.Mode().Perm())
	}
	m := testManager()
	go http.Serve(ln, m.adminMux())
	leaf := addTestLeaf(m, "w", wlA)
	other := addTestLeaf(m, "w2", wlB)

	// silence the client's stdout
	stdout := os.Stdout
	os.Stdout, _ = os.Open(os.DevNull)
	defer func() { os.Stdout = stdout }()

	if rc := runAdminClient([]string{"-socket", sock, "revoke", "-leaf", leaf}); rc != 0 {
		t.Fatalf("admin revoke -leaf: rc %d", rc)
	}
	if rc := runAdminClient([]string{"-socket", sock, "revoke", "-spiffe-id", wlB}); rc != 0 {
		t.Fatalf("admin revoke -spiffe-id: rc %d", rc)
	}
	m.mu.Lock()
	gone := !m.tree.Has(leaf) && !m.tree.Has(other)
	_, idRevoked := m.revokedIDs[wlB]
	m.mu.Unlock()
	if !gone || !idRevoked {
		t.Fatalf("admin revocations not applied: leaves gone=%v identity revoked=%v", gone, idRevoked)
	}
	if rc := runAdminClient([]string{"-socket", sock, "unrevoke", "-spiffe-id", wlB}); rc != 0 {
		t.Fatalf("admin unrevoke: rc %d", rc)
	}
	m.mu.Lock()
	_, idRevoked = m.revokedIDs[wlB]
	m.mu.Unlock()
	if idRevoked {
		t.Fatal("unrevoke not applied")
	}
	if rc := runAdminClient([]string{"-socket", sock, "unrevoke", "-leaf", leaf}); rc == 0 {
		t.Fatal("unrevoke by leaf is not a thing and must be refused")
	}
}
