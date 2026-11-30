package vcer

import "fmt"

// Change is one entry of a CA update: VCER's (part, hash, poi, bm, revoked)
// tuple for a single tree.
type Change struct {
	Leaf    string `json:"leaf"`
	Proof   PoI    `json:"proof"`
	Revoked bool   `json:"revoked"`
}

// The system sends exactly one certificate state change per update package
// (TANET paper §3.3: Server rebuilds the SMT and pushes the new root plus the
// changed leaf's PoI; every Agent/Workload updates its own PoI locally).
// With a single change VCER's PoI update is always correct; multi-change
// batches are not supported yet (see ApplyChangesVCER).

// Op is one requested tree change.
type Op struct {
	Leaf   string `json:"leaf"`
	Revoke bool   `json:"revoke"`
}

// Apply performs one change on the tree and returns the update entry to
// broadcast. ok is false for a no-op (adding a live leaf or revoking an
// absent one): nothing changed and nothing must be sent, because VCER's PoI
// update misreads no-op changes.
func (t *Tree) Apply(op Op) (c Change, ok bool) {
	if op.Revoke == !t.Has(op.Leaf) {
		return Change{}, false
	}
	if op.Revoke {
		t.Revoke(op.Leaf)
	} else {
		t.Add(op.Leaf)
	}
	return Change{Leaf: op.Leaf, Proof: t.Path(op.Leaf), Revoked: op.Revoke}, true
}

// ApplyChange updates a holder's own PoI for one received change: adopt the
// proof if the change is the holder's own leaf, otherwise recompute the one
// sibling that lies on the changed path (smt_util.update_poi_with_poi).
// The caller should then Verify against the new root and request a full PoI
// from the Leader if it does not match (e.g. after a missed update).
func ApplyChange(myLeaf string, my *PoI, c Change) error {
	if c.Leaf == myLeaf {
		*my = c.Proof.Clone()
		return nil
	}
	return UpdatePoIWithPoI(myLeaf, my, c.Leaf, c.Proof, c.Revoked)
}

// ApplyChangesVCER is an exact port of node.process_update for a batch whose
// proofs were all taken after the whole batch. It is kept only to cross-check
// against the original code: for batches with more than one change it is not
// always correct (it compares the holder's pre-batch bitmap with post-batch
// ones), which is why the system sends one change per update.
func ApplyChangesVCER(myLeaf string, my *PoI, changes []Change) error {
	for _, c := range changes {
		if c.Leaf == myLeaf {
			*my = c.Proof.Clone()
			return nil
		}
		if err := UpdatePoIWithPoI(myLeaf, my, c.Leaf, c.Proof, c.Revoked); err != nil {
			return err
		}
	}
	return nil
}

// UpdatePoIWithPoI is a line-by-line port of smt_util.update_poi_with_poi:
// patch my PoI (in place) using the post-change PoI of another leaf. Python
// list semantics (negative indices) are reproduced so behaviour matches the
// original exactly; an out-of-range access (IndexError in Python) is
// returned as an error.
func UpdatePoIWithPoI(myLeaf string, my *PoI, newLeaf string, upd PoI, revoked bool) (err error) {
	if myLeaf == newLeaf {
		return nil // process_update handles the holder's own leaf separately
	}
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("vcer: update_poi_with_poi: %v", r)
		}
	}()

	myPos := posOf(myLeaf)
	newPos := posOf(newLeaf)
	xorHash := myPos.xor(newPos)
	andPath := my.Bitmap.and(upd.Bitmap)
	top := func(b pos, i int) int { return b.bit(Depth - 1 - i) } // bit i counted from the root

	// target position is the left-most 1 in xor_hash (where the two paths split)
	target := -1
	for i := 0; i < Depth; i++ {
		if top(xorHash, i) == 1 {
			target = i
			break
		}
	}

	pathCount := 0
	isUpdate, isRemoval := false, false
loop:
	for i := 0; i < Depth; i++ {
		if top(andPath, i) == 1 {
			switch {
			case i < target:
				pathCount++
				// shared PoI elements above the split must be identical
				my.Siblings[pyIndex(len(my.Siblings)-pathCount, len(my.Siblings))] =
					upd.Siblings[pyIndex(len(upd.Siblings)-pathCount, len(upd.Siblings))]
			case i == target:
				pathCount++
				if len(upd.Siblings) == pathCount {
					pathCount--
					isRemoval = true
				} else {
					isUpdate = true
				}
				break loop
			default:
				isUpdate = false
				if top(upd.Bitmap, target) == 0 {
					isRemoval = true
				}
				break loop
			}
		}
		if i == Depth-1 {
			newT, myT := top(upd.Bitmap, target), top(my.Bitmap, target)
			switch {
			case newT == 0 && myT == 1:
				isRemoval = true
			case newT == 1 && myT == 0:
				// insert, handled below
			default:
				found := false
				for j := target + 1; j < Depth; j++ {
					if top(upd.Bitmap, j) == 1 {
						found = true
					}
				}
				if !found {
					return nil
				}
				pathCount++
				isUpdate = true
			}
		}
	}

	updateHash := ""
	if !isRemoval {
		updateHash = CalcPathRoot(newLeaf, upd, target+1, revoked)
	}
	n := len(my.Siblings)
	switch {
	case isUpdate:
		my.Siblings[pyIndex(n-pathCount, n)] = updateHash
	case !isRemoval:
		my.Siblings = pyInsert(my.Siblings, n-pathCount, updateHash)
		my.Bitmap = my.Bitmap.withBit(Depth-1-target, 1)
	default:
		my.Siblings = pyPop(my.Siblings, n-pathCount-1)
		my.Bitmap = my.Bitmap.withBit(Depth-1-target, 0)
	}
	return nil
}

// pyIndex resolves a Python list index (negative counts from the end).
func pyIndex(i, n int) int {
	if i < 0 {
		i += n
	}
	if i < 0 || i >= n {
		panic(fmt.Sprintf("list index %d out of range (len %d)", i, n))
	}
	return i
}

// pyInsert mirrors list.insert (index clamped like Python).
func pyInsert(s []string, i int, v string) []string {
	n := len(s)
	if i < 0 {
		i += n
		if i < 0 {
			i = 0
		}
	}
	if i > n {
		i = n
	}
	s = append(s, "")
	copy(s[i+1:], s[i:])
	s[i] = v
	return s
}

// pyPop mirrors list.pop(i).
func pyPop(s []string, i int) []string {
	i = pyIndex(i, len(s))
	return append(s[:i], s[i+1:]...)
}
