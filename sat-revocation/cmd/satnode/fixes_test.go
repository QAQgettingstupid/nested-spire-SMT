package main

// Regression tests for 發現問題.md items 3-6.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"satrev/vcer"
	"satrev/wire"
)

// Item 4: a rotated-out certificate with the PoI it had before the rotation
// must be rejected (the rotation raises the floor like a revocation).
func TestRotatedOutCertificateRejected(t *testing.T) {
	l, pub := newFakeLeader(t)
	oldLeaf := vcer.Hash("agent3 old workload SVID")
	mine := vcer.Hash("agent1 workload SVID")
	l.apply(oldLeaf, false, "register") // #1
	l.apply(mine, false, "register")    // #2
	oldPoI := poiMsg{Epoch: "e", Seq: 2, Proof: l.tree.Path(oldLeaf)}
	newLeaf := vcer.Hash("agent3 new workload SVID")
	l.apply(newLeaf, false, "register")  // #3
	l.apply(oldLeaf, true, "rotate-out") // #4
	m := memberAt(pub, l, mine, 4)

	if v := m.checkLocked(oldLeaf, oldPoI); v.Accept {
		t.Fatalf("rotated-out certificate accepted with its old PoI (floor %d): %s", m.floor, v.Reason)
	}
	if v := m.checkLocked(newLeaf, poiMsg{Epoch: "e", Seq: 4, Proof: l.tree.Path(newLeaf)}); !v.Accept {
		t.Fatalf("new certificate rejected: %s", v.Reason)
	}
}

// Item 3: cut off from the Leader for longer than -max-leader-silence, a
// member accepts nobody (it may have missed revocations).
func TestFailClosedWithoutLeader(t *testing.T) {
	l, pub := newFakeLeader(t)
	peer := vcer.Hash("agent7 workload SVID")
	mine := vcer.Hash("agent6 workload SVID")
	l.apply(peer, false, "register")
	l.apply(mine, false, "register")
	m := memberAt(pub, l, mine, 2)
	in := poiMsg{Epoch: "e", Seq: 2, Proof: l.tree.Path(peer)}

	if v := m.checkLocked(peer, in); !v.Accept {
		t.Fatalf("valid peer rejected while the Leader is in contact: %s", v.Reason)
	}
	m.lastLeader = time.Now().Add(-*maxSilence - time.Second)
	v := m.checkLocked(peer, in)
	if v.Accept || !strings.HasPrefix(v.Reason, reasonSilent) {
		t.Fatalf("peer accepted %s after the Leader went silent: %s", *maxSilence, v.Reason)
	}
	// a heartbeat brings it back
	hb := l.roots[2]
	m.handle(wire.StreamMsg{Heartbeat: &hb})
	if v := m.checkLocked(peer, in); !v.Accept {
		t.Fatalf("valid peer still rejected after a heartbeat: %s", v.Reason)
	}
}

// Item 5: offer must never block, even when called repeatedly while the
// registrar is not reading (it is called with n.mu held).
func TestOfferNeverBlocks(t *testing.T) {
	n := &node{newCred: make(chan *credential, 1)}
	done := make(chan struct{})
	go func() {
		for i := 0; i < 100; i++ {
			n.offer(&credential{})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("offer blocked")
	}
	last := &credential{}
	n.offer(last)
	if got := <-n.newCred; got != last {
		t.Fatal("offer did not keep the newest credential")
	}
}

// Item 6: a resync response whose PoI does not match its root (or that is
// for another leaf) is not applied.
func TestResyncChecksResponse(t *testing.T) {
	l, pub := newFakeLeader(t)
	mine := vcer.Hash("agent1 workload SVID")
	other := vcer.Hash("agent2 workload SVID")
	l.apply(mine, false, "register")  // #1
	l.apply(other, false, "register") // #2
	m := memberAt(pub, l, mine, 1)
	m.poi = vcer.PoI{} // as left after #1
	good := m.poi

	for name, resp := range map[string]wire.ProofResponse{
		"PoI of another leaf": {Leaf: mine, Proof: l.tree.Path(other), Root: l.roots[2], Live: true},
		"wrong leaf":          {Leaf: other, Proof: l.tree.Path(other), Root: l.roots[2], Live: true},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			json.NewEncoder(w).Encode(resp)
		}))
		*manager = srv.URL
		m.resync()
		srv.Close()
		if m.root.Seq != 1 || len(m.poi.Siblings) != len(good.Siblings) {
			t.Fatalf("%s: bad resync response applied (root #%d)", name, m.root.Seq)
		}
	}
	// a correct response is applied
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(wire.ProofResponse{Leaf: mine, Proof: l.tree.Path(mine), Root: l.roots[2], Live: true})
	}))
	defer srv.Close()
	*manager = srv.URL
	m.resync()
	if m.root.Seq != 2 || !vcer.Verify(m.root.Root, mine, m.poi) {
		t.Fatalf("valid resync response not applied (root #%d)", m.root.Seq)
	}
}

// A slow Leader does not hold n.mu during the resync request (peer checks
// and status writes go on), and a response that no longer fits when it
// arrives (re-registered meanwhile, or older than the root now held) is not
// applied.
func TestResyncWithoutLock(t *testing.T) {
	l, pub := newFakeLeader(t)
	mine := vcer.Hash("agent1 workload SVID")
	other := vcer.Hash("agent2 workload SVID")
	l.apply(mine, false, "register")  // #1
	l.apply(other, false, "register") // #2
	m := memberAt(pub, l, mine, 1)

	release := make(chan struct{})
	asked := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked <- struct{}{}
		<-release
		json.NewEncoder(w).Encode(wire.ProofResponse{Leaf: mine, Proof: l.tree.Path(mine), Root: l.roots[2], Live: true})
	}))
	defer srv.Close()
	*manager = srv.URL

	done := make(chan struct{})
	go func() { m.resync(); close(done) }()
	<-asked
	// the request is in flight: the lock must be free
	locked := make(chan struct{})
	go func() { m.mu.Lock(); close(locked) }()
	select {
	case <-locked:
	case <-time.After(time.Second):
		t.Fatal("n.mu is held while the resync request waits for the Leader")
	}
	m.leaf = other // re-registered with another certificate meanwhile
	m.mu.Unlock()
	close(release)
	<-done
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.root.Seq != 1 {
		t.Fatalf("resync response for the old leaf applied after re-registration (root #%d)", m.root.Seq)
	}

	// a response older than the root held now is ignored
	m.leaf = mine
	m.setRootLocked(l.roots[2])
	old := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(wire.ProofResponse{Leaf: mine, Proof: vcer.PoI{}, Root: l.roots[1], Live: true})
	}))
	defer old.Close()
	*manager = old.URL
	m.mu.Unlock()
	m.resync()
	m.mu.Lock()
	if m.root.Seq != 2 {
		t.Fatalf("older resync response applied (root #%d)", m.root.Seq)
	}
}
