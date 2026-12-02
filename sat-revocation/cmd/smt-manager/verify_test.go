package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"satrev/vcer"
	"satrev/wire"
)

// memberAt is what a member would hold right after an update: its leaf, the
// PoI for it and the signed root of that moment.
func memberAt(m *manager, name, leaf string) verifyMember {
	m.mu.Lock()
	defer m.mu.Unlock()
	return verifyMember{Name: name, Role: "workload", Leaf: leaf, Proof: m.tree.Path(leaf), Root: m.root}
}

func verifyOne(t *testing.T, m *manager, mem verifyMember) verifyResult {
	t.Helper()
	res := m.verifyMembers(verifyRequest{Members: []verifyMember{mem}})
	if len(res.Members) != 1 {
		t.Fatalf("got %d results, want 1", len(res.Members))
	}
	return res.Members[0]
}

func isTrue(p *bool) bool  { return p != nil && *p }
func isFalse(p *bool) bool { return p != nil && !*p }

// A member on an older root (registrations, a rotation and a revocation
// happened since) is checked against the root the Leader signed at its seq.
func TestVerifyOldRootFound(t *testing.T) {
	m := testManager()
	a := addTestLeaf(m, "a", wlA)
	old := memberAt(m, "agentA", a) // member A as of this update
	oldSeq := old.Root.Seq
	b := addTestLeaf(m, "b", wlB)
	c := addTestLeaf(m, "c", "spiffe://example.org/nestedA/agent3/workload")
	// rotation: b's identity gets a new leaf, the old one is rotated out
	addTestLeaf(m, "b2", wlB)
	m.mu.Lock()
	info := m.live[b]
	delete(m.live, b)
	m.applyLocked(vcer.Op{Leaf: b, Revoke: true}, info, "rotate-out")
	m.revokeLeafLocked(c, "test revocation")
	seq := m.seq
	m.mu.Unlock()

	r := verifyOne(t, m, old)
	if r.History != "found" || !isTrue(r.RootMatch) || !isTrue(r.PoIRebuilds) {
		t.Fatalf("old root: %+v, want found / root_match / poi_rebuilds", r)
	}
	if r.MemberSeq != oldSeq || r.Behind != int64(seq-oldSeq) {
		t.Fatalf("member_seq %d behind %d, want %d and %d", r.MemberSeq, r.Behind, oldSeq, seq-oldSeq)
	}
	if !r.BelowFloor {
		t.Fatal("a root older than the last revocation must be below the floor")
	}
	if !r.LiveNow {
		t.Fatal("leaf a is still in the tree")
	}

	// the current root: not behind, not below the floor
	cur := memberAt(m, "agentA", a)
	r = verifyOne(t, m, cur)
	if r.History != "found" || !isTrue(r.RootMatch) || !isTrue(r.PoIRebuilds) || r.Behind != 0 || r.BelowFloor {
		t.Fatalf("current root: %+v", r)
	}

	// a revoked leaf is no longer live
	r = verifyOne(t, m, verifyMember{Name: "agentC", Leaf: c, Root: cur.Root})
	if r.LiveNow {
		t.Fatal("revoked leaf reported live")
	}
}

func TestVerifyTampered(t *testing.T) {
	m := testManager()
	a := addTestLeaf(m, "a", wlA)
	addTestLeaf(m, "b", wlB)
	mem := memberAt(m, "agentA", a)

	// forged PoI: one sibling altered
	bad := mem
	bad.Proof = mem.Proof.Clone()
	if len(bad.Proof.Siblings) == 0 {
		t.Fatal("test tree too small: PoI has no siblings")
	}
	s := []byte(bad.Proof.Siblings[0])
	s[0] ^= 1
	bad.Proof.Siblings[0] = string(s)
	if r := verifyOne(t, m, bad); r.History != "found" || !isTrue(r.RootMatch) || !isFalse(r.PoIRebuilds) {
		t.Fatalf("forged PoI: %+v, want root_match=true poi_rebuilds=false", r)
	}

	// forged root hash
	bad = mem
	bad.Root.Root = strings.Repeat("0", len(mem.Root.Root))
	if r := verifyOne(t, m, bad); !isFalse(r.RootMatch) {
		t.Fatalf("forged root hash: %+v, want root_match=false", r)
	}

	// forged signature
	bad = mem
	bad.Root.Sig = append([]byte(nil), mem.Root.Sig...)
	bad.Root.Sig[0] ^= 1
	if r := verifyOne(t, m, bad); !isFalse(r.RootMatch) || !isTrue(r.PoIRebuilds) {
		t.Fatalf("forged signature: %+v, want root_match=false (PoI itself still rebuilds)", r)
	}
}

func TestVerifyAheadEpochNoRoot(t *testing.T) {
	m := testManager()
	a := addTestLeaf(m, "a", wlA)
	mem := memberAt(m, "agentA", a)

	ahead := mem
	ahead.Root.Seq = mem.Root.Seq + 5
	if r := verifyOne(t, m, ahead); r.History != "ahead" || r.RootMatch != nil || r.PoIRebuilds != nil {
		t.Fatalf("ahead: %+v", r)
	}
	other := mem
	other.Root.Epoch = "another-epoch"
	if r := verifyOne(t, m, other); r.History != "epoch-mismatch" {
		t.Fatalf("epoch: %+v", r)
	}
	if r := verifyOne(t, m, verifyMember{Name: "agentX", Leaf: a}); r.History != "no-root" {
		t.Fatalf("no root: %+v", r)
	}
}

func TestVerifyHistoryTrimmed(t *testing.T) {
	m := testManager()
	a := addTestLeaf(m, "a", wlA)
	old := memberAt(m, "agentA", a)
	addTestLeaf(m, "b", wlB)
	addTestLeaf(m, "c", "spiffe://example.org/nestedA/agent3/workload")

	// drop the oldest updates from history, as when more than maxLog happened
	m.mu.Lock()
	drop := len(m.history) - 1
	m.history = append([]wire.Update(nil), m.history[drop:]...)
	m.trimmed += uint64(drop)
	m.mu.Unlock()
	if r := verifyOne(t, m, old); r.History != "not-kept" || r.RootMatch != nil || r.PoIRebuilds != nil {
		t.Fatalf("trimmed: %+v, want not-kept with null checks", r)
	}

	// after a restart history is empty (trimmed = seq): the current root
	// can still be checked
	m.mu.Lock()
	m.history = nil
	m.trimmed = m.seq
	m.mu.Unlock()
	cur := memberAt(m, "agentA", a)
	if r := verifyOne(t, m, cur); r.History != "found" || !isTrue(r.RootMatch) || !isTrue(r.PoIRebuilds) {
		t.Fatalf("current root with empty history: %+v", r)
	}
	if res := m.verifyMembers(verifyRequest{}); res.Leader.HistoryFrom != m.seq {
		t.Fatalf("history_from %d, want %d (only the current root)", res.Leader.HistoryFrom, m.seq)
	}
}

// /v1/verify is on the admin socket only, never on the ISL member API.
func TestMemberAPICannotVerify(t *testing.T) {
	m := testManager()
	a := addTestLeaf(m, "a", wlA)
	body, _ := json.Marshal(verifyRequest{Members: []verifyMember{memberAt(m, "agentA", a)}})

	member := httptest.NewServer(m.memberMux())
	defer member.Close()
	resp, err := http.Post(member.URL+"/v1/verify", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("member API /v1/verify: HTTP %d, want 404", resp.StatusCode)
	}

	admin := httptest.NewServer(m.adminMux())
	defer admin.Close()
	resp, err = http.Post(admin.URL+"/v1/verify", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	var got verifyResponse
	json.NewDecoder(resp.Body).Decode(&got)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(got.Members) != 1 || got.Members[0].History != "found" {
		t.Fatalf("admin API /v1/verify: HTTP %d %+v", resp.StatusCode, got)
	}

	// oversized request
	big := bytes.Repeat([]byte(" "), maxVerifyBody+10)
	resp, err = http.Post(admin.URL+"/v1/verify", "application/json", bytes.NewReader(big))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized request: HTTP %d, want 413", resp.StatusCode)
	}
}
