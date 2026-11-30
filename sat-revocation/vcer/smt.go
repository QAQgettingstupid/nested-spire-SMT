// Package vcer is a Go port of the Sparse Merkle Tree used by V'CER
// (Koisser et al., USENIX Security 2022): smt.py (CA-side tree) and the PoI
// helpers of smt_util.py (node-side verification and PoI patching).
//
// It keeps VCER's exact conventions so results can be cross-checked against
// the original Python code:
//   - hashes are lowercase hex strings; H(x) = sha256(x as UTF-8 text)
//   - the empty hash is "" and H("" + "") = "", so empty subtrees cost nothing
//   - a leaf's address is its own hash value (depth 256)
//   - a PoI only lists non-empty siblings, ordered from the leaf upwards, plus
//     a bitmap marking which levels they belong to
//   - revoking a leaf clears it back to ""
package vcer

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

// Empty is the hash of an empty leaf/subtree.
const Empty = ""

// Hash mirrors hashf.minhash: SHA-256 hex digest of the text, "" for "".
func Hash(text string) string {
	if text == "" {
		return Empty
	}
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

// hashAdd mirrors hashf.hashadd: H(left + right).
func hashAdd(left, right string) string { return Hash(left + right) }

// LeafHash is the leaf value committed for a certificate: SHA-256 of its DER
// bytes as a hex string (the paper's H(SVID)).
func LeafHash(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// PoI is a proof of inclusion: VCER's (path, path_bm) pair.
type PoI struct {
	Siblings []string `json:"siblings"`
	Bitmap   Bitmap   `json:"-"`
}

type poiJSON struct {
	Siblings []string `json:"siblings"`
	Bitmap   string   `json:"bitmap"`
}

// MarshalJSON encodes the bitmap as a hex integer, matching the Python side.
func (p PoI) MarshalJSON() ([]byte, error) {
	s := p.Siblings
	if s == nil {
		s = []string{}
	}
	return json.Marshal(poiJSON{Siblings: s, Bitmap: BitmapHex(p.Bitmap)})
}

// UnmarshalJSON is the inverse of MarshalJSON.
func (p *PoI) UnmarshalJSON(b []byte) error {
	var v poiJSON
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	bm, err := ParseBitmap(v.Bitmap)
	if err != nil {
		return err
	}
	p.Siblings, p.Bitmap = v.Siblings, bm
	if p.Siblings == nil {
		p.Siblings = []string{}
	}
	return nil
}

// Clone returns a deep copy.
func (p PoI) Clone() PoI {
	return PoI{Siblings: append([]string(nil), p.Siblings...), Bitmap: p.Bitmap}
}

type nodeKey struct {
	depth int
	pos   pos // 葉節點256bits的位置，VCER設定每層節點編號皆為從左至右的二進位編號，依序為000、001...，所以要標註層數做區別
}

// Tree is the CA-side SMT (smt.py SMT class): a lookup table holding only
// non-empty nodes.
type Tree struct {
	nodes  map[nodeKey]string
	leaves map[string]struct{}
	root   string
}

// NewTree returns an empty tree (root "").
func NewTree() *Tree {
	return &Tree{nodes: map[nodeKey]string{}, leaves: map[string]struct{}{}}
}

// Root returns the current root hash ("" for an empty tree).
func (t *Tree) Root() string { return t.root }

// Len returns the number of live leaves.
func (t *Tree) Len() int { return len(t.leaves) }

// Has reports whether leaf is currently live.
func (t *Tree) Has(leaf string) bool {
	_, ok := t.leaves[leaf]
	return ok
}

// LeafAt reads the value stored in the tree's node table at the leaf
// position addressed by h ("" if that leaf is empty).
func (t *Tree) LeafAt(h string) string { return t.get(posOf(h), Depth) }

// Leaves returns the live leaves (unordered).
func (t *Tree) Leaves() []string {
	out := make([]string, 0, len(t.leaves))
	for l := range t.leaves {
		out = append(out, l)
	}
	return out
}

func (t *Tree) get(p pos, depth int) string {
	return t.nodes[nodeKey{depth, p.normalize(depth)}]
}

func (t *Tree) set(p pos, depth int, val string) {
	k := nodeKey{depth, p.normalize(depth)}
	if val == Empty {
		delete(t.nodes, k)
		return
	}
	t.nodes[k] = val
}

// Add inserts a leaf and returns the new root (smt.add_node(h)).
func (t *Tree) Add(leaf string) string { return t.update(leaf, false) }

// Revoke clears a leaf and returns the new root (smt.add_node(h, revoke=True)).
func (t *Tree) Revoke(leaf string) string { return t.update(leaf, true) }

func (t *Tree) update(leaf string, revoke bool) string {
	hp := posOf(leaf)
	if revoke {
		t.set(hp, Depth, Empty)
		delete(t.leaves, leaf)
	} else {
		t.set(hp, Depth, leaf)
		t.leaves[leaf] = struct{}{}
	}
	for i := 0; i < Depth; i++ {
		var l, r string
		if hp.bit(i) == 1 {
			l = t.get(hp.withBit(i, 0), Depth-i)
			r = t.get(hp, Depth-i)
		} else {
			l = t.get(hp, Depth-i)
			r = t.get(hp.withBit(i, 1), Depth-i)
		}
		t.set(hp, Depth-i-1, hashAdd(l, r))
	}
	t.root = t.get(pos{}, 0)
	return t.root
}

// Path builds the PoI for a leaf position (smt.path). It works for any
// position, so it also yields the non-membership proof of a revoked leaf.
func (t *Tree) Path(leaf string) PoI {
	hp := posOf(leaf)
	var p PoI
	p.Siblings = []string{}
	for i := 0; i < Depth; i++ {
		neighbor := hp.withBit(i, 1-hp.bit(i))
		nh := t.get(neighbor, Depth-i)
		if nh != Empty {
			p.Bitmap = p.Bitmap.withBit(i, 1)
			p.Siblings = append(p.Siblings, nh)
		}
	}
	return p
}

// CalcPathRoot mirrors smt_util.calc_path_root: the hash at depth lvl implied
// by a PoI (lvl 0 = the root). With revoked, the leaf itself is taken as empty.
func CalcPathRoot(leaf string, p PoI, lvl int, revoked bool) string {
	hp := posOf(leaf)
	result := leaf
	if revoked {
		result = Empty
	}
	k := 0
	for i := 0; i < Depth-lvl; i++ {
		neighbor := Empty
		if p.Bitmap.bit(i) == 1 {
			if k < len(p.Siblings) {
				neighbor = p.Siblings[k]
			}
			k++
		}
		if hp.bit(i) == 1 {
			result = hashAdd(neighbor, result)
		} else {
			result = hashAdd(result, neighbor)
		}
	}
	return result
}

// Verify reports whether leaf is live under root according to p.
func Verify(root, leaf string, p PoI) bool {
	return root != Empty && CalcPathRoot(leaf, p, 0, false) == root
}
