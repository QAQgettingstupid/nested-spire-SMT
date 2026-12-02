package vcer

import (
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"testing"
)

func readVectors() ([]byte, error) {
	if raw, err := os.ReadFile("testdata/vectors.json"); err == nil {
		return raw, nil
	}
	f, err := os.Open("testdata/vectors.json.gz")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(zr)
}

func poiEqual(a, b PoI) bool {
	return a.Bitmap == b.Bitmap && slices.Equal(a.Siblings, b.Siblings)
}

func show(p PoI) string { return fmt.Sprintf("bm=%s sib=%d", BitmapHex(p.Bitmap), len(p.Siblings)) }

func TestBasicMembership(t *testing.T) {
	tr := NewTree()
	if tr.Root() != Empty {
		t.Fatal("empty tree must have empty root")
	}
	leaves := []string{}
	for i := 0; i < 8; i++ {
		l := Hash(fmt.Sprintf("cert-%d", i))
		leaves = append(leaves, l)
		tr.Add(l)
	}
	for _, l := range leaves {
		if !Verify(tr.Root(), l, tr.Path(l)) {
			t.Fatalf("leaf %s does not verify", l[:8])
		}
	}
	victim := leaves[5]
	old := tr.Path(victim)
	tr.Revoke(victim)
	if Verify(tr.Root(), victim, old) {
		t.Fatal("revoked leaf still verifies with its old PoI")
	}
	if Verify(tr.Root(), victim, tr.Path(victim)) {
		t.Fatal("revoked leaf verifies with a fresh PoI")
	}
	if CalcPathRoot(victim, tr.Path(victim), 0, true) != tr.Root() {
		t.Fatal("non-membership proof for revoked leaf does not match root")
	}
	if tr.Len() != 7 {
		t.Fatalf("Len = %d, want 7", tr.Len())
	}
}

func TestApplyNoOp(t *testing.T) {
	tr := NewTree()
	l := Hash("x")
	if _, ok := tr.Apply(Op{Leaf: l, Revoke: true}); ok {
		t.Fatal("revoking an absent leaf must be a no-op")
	}
	if _, ok := tr.Apply(Op{Leaf: l}); !ok {
		t.Fatal("adding a new leaf must produce a change")
	}
	if _, ok := tr.Apply(Op{Leaf: l}); ok {
		t.Fatal("re-adding a live leaf must be a no-op")
	}
}

func TestPoIJSONRoundTrip(t *testing.T) {
	tr := NewTree()
	for i := 0; i < 5; i++ {
		tr.Add(Hash(fmt.Sprint(i)))
	}
	p := tr.Path(Hash("3"))
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	var q PoI
	if err := json.Unmarshal(b, &q); err != nil {
		t.Fatal(err)
	}
	if !poiEqual(p, q) {
		t.Fatalf("round trip mismatch: %s vs %s", show(p), show(q))
	}
}

type vectors struct {
	Cases []struct {
		Name  string `json:"name"`
		Mode  string `json:"mode"`
		Steps []struct {
			Ops []struct {
				Leaf   string `json:"leaf"`
				Revoke bool   `json:"revoke"`
			} `json:"ops"`
			Root    string   `json:"root"`
			Changes []Change `json:"changes"`
			Holders []struct {
				Leaf    string `json:"leaf"`
				Before  PoI    `json:"before"`
				Truth   PoI    `json:"truth"`
				PyAfter *PoI   `json:"py_after"`
				PyError string `json:"py_error"`
			} `json:"holders"`
		} `json:"steps"`
	} `json:"cases"`
}

// TestCrossCheckVCER replays vectors produced by the original Python VCER
// (testdata/gen_vectors.py) and requires identical roots, PoIs and updated
// PoIs. In "single" mode every updated PoI must also equal the true PoI.
//
// The vectors are committed (testdata/vectors.json.gz, ~0.8 MB) so the
// check runs everywhere without the original VCER code; a missing file is a
// failure, not a skip. testdata/vectors.json (uncompressed), if present,
// takes precedence (freshly regenerated vectors).
func TestCrossCheckVCER(t *testing.T) {
	raw, err := readVectors()
	if err != nil {
		t.Fatalf("no cross-check vectors: %v (regenerate with testdata/gen_vectors.py)", err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			tr := NewTree()
			var holders, correct, wrong, errs int
			for si, s := range c.Steps {
				if c.Mode == "single" {
					if len(s.Ops) != 1 || len(s.Changes) != 1 {
						t.Fatalf("step %d: single mode with %d ops", si, len(s.Ops))
					}
					got, ok := tr.Apply(Op{Leaf: s.Ops[0].Leaf, Revoke: s.Ops[0].Revoke})
					if !ok || got.Leaf != s.Changes[0].Leaf || got.Revoked != s.Changes[0].Revoked ||
						!poiEqual(got.Proof, s.Changes[0].Proof) {
						t.Fatalf("step %d: Apply result differs from VCER (ok=%v)", si, ok)
					}
				} else {
					for _, op := range s.Ops {
						if op.Revoke {
							tr.Revoke(op.Leaf)
						} else {
							tr.Add(op.Leaf)
						}
					}
					for _, ch := range s.Changes {
						if got := tr.Path(ch.Leaf); !poiEqual(got, ch.Proof) {
							t.Fatalf("step %d: PoI of changed leaf %s: go %s, VCER %s", si, ch.Leaf[:8], show(got), show(ch.Proof))
						}
					}
				}
				if tr.Root() != s.Root {
					t.Fatalf("step %d: root %q, VCER %q", si, tr.Root(), s.Root)
				}
				for _, h := range s.Holders {
					holders++
					if got := tr.Path(h.Leaf); !poiEqual(got, h.Truth) {
						t.Fatalf("step %d: true PoI of %s differs: go %s, VCER %s", si, h.Leaf[:8], show(got), show(h.Truth))
					}
					updated := h.Before.Clone()
					if c.Mode == "single" {
						err = ApplyChange(h.Leaf, &updated, s.Changes[0])
					} else {
						err = ApplyChangesVCER(h.Leaf, &updated, s.Changes)
					}
					switch {
					case h.PyError != "":
						errs++
						if err == nil {
							t.Errorf("step %d holder %s: VCER raised %s, Go did not", si, h.Leaf[:8], h.PyError)
						}
						continue
					case err != nil:
						t.Fatalf("step %d holder %s: Go error %v, VCER succeeded", si, h.Leaf[:8], err)
					case !poiEqual(updated, *h.PyAfter):
						t.Fatalf("step %d holder %s: updated PoI go %s, VCER %s", si, h.Leaf[:8], show(updated), show(*h.PyAfter))
					}
					if poiEqual(updated, h.Truth) {
						correct++
					} else {
						wrong++
					}
				}
			}
			t.Logf("%-16s %3d updates, %4d holder PoI updates: correct %d, wrong %d, error %d",
				c.Name, len(c.Steps), holders, correct, wrong, errs)
			if c.Mode == "single" && (wrong > 0 || errs > 0) {
				t.Errorf("single-change updates must always yield the true PoI")
			}
		})
	}
}

// TestSingleChangeRandomized stresses Apply + ApplyChange: every live leaf
// keeps its own PoI and must still verify after each single-change update.
func TestSingleChangeRandomized(t *testing.T) {
	r := newRand(7)
	tr := NewTree()
	pool := make([]string, 300)
	for i := range pool {
		pool[i] = Hash(fmt.Sprintf("leaf-%d", i))
	}
	held := map[string]PoI{}
	updates := 0
	for step := 0; step < 1500; step++ {
		l := pool[r.intn(len(pool))]
		c, ok := tr.Apply(Op{Leaf: l, Revoke: tr.Has(l)})
		if !ok {
			t.Fatalf("step %d: genuine change reported as no-op", step)
		}
		if c.Revoked {
			delete(held, c.Leaf)
		}
		for leaf, p := range held {
			if err := ApplyChange(leaf, &p, c); err != nil {
				t.Fatalf("step %d: %v", step, err)
			}
			if !Verify(tr.Root(), leaf, p) {
				t.Fatalf("step %d: updated PoI of %s does not verify", step, leaf[:8])
			}
			held[leaf] = p
			updates++
		}
		if !c.Revoked {
			held[c.Leaf] = c.Proof.Clone()
		}
	}
	t.Logf("%d single-change updates, %d holder PoI updates verified, final tree %d leaves", 1500, updates, tr.Len())
}

// tiny deterministic PRNG so the test does not depend on math/rand versions
type prng struct{ s uint64 }

func newRand(seed uint64) *prng { return &prng{s: seed*2654435761 + 1} }
func (p *prng) intn(n int) int {
	p.s ^= p.s << 13
	p.s ^= p.s >> 7
	p.s ^= p.s << 17
	return int(p.s % uint64(n))
}
