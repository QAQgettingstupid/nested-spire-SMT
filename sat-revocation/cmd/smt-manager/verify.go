package main

// POST /v1/verify (Leader admin socket only, read-only): check what member
// satellites report holding against the roots the Leader actually signed.
//
// check-smt.sh reads every member's status file on the VM host and sends them
// here in one request. For each member the Leader looks up the root it signed
// at the member's seq (the current one or one kept in history) and checks:
//   - root_match:   the member's signed root equals that one exactly
//                   (root hash, last_revoke, time, signature)
//   - poi_rebuilds: the member's leaf + PoI rebuild that root (vcer.Verify,
//                   the same check members make on each other)
// So the check does not need the tree to stand still while it runs, nor old
// PoIs: every member is compared with the version it holds.

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"

	"satrev/vcer"
	"satrev/wire"
)

const maxVerifyBody = 1 << 20

// verifyMember is the part of a satnode status file (status in
// cmd/satnode/main.go) the check needs; other fields are ignored.
type verifyMember struct {
	Name     string          `json:"name"`
	Role     string          `json:"role"`
	SpiffeID string          `json:"spiffe_id"`
	Serial   string          `json:"serial"`
	Leaf     string          `json:"leaf"`
	Proof    vcer.PoI        `json:"proof"`
	Root     wire.SignedRoot `json:"root"`
}

type verifyRequest struct {
	Members []verifyMember `json:"members"`
}

type verifyLeader struct {
	Epoch       string `json:"epoch"`
	Seq         uint64 `json:"seq"`
	Root        string `json:"root"`
	LastRevoke  uint64 `json:"last_revoke"`
	Trimmed     uint64 `json:"trimmed"`
	HistoryFrom uint64 `json:"history_from"` // oldest seq that can still be checked
}

type verifyResult struct {
	Name     string `json:"name"`
	Role     string `json:"role"`
	SpiffeID string `json:"spiffe_id"`
	Serial   string `json:"serial"`
	Leaf     string `json:"leaf"`
	// MemberSeq is the seq of the root the member holds
	MemberSeq uint64 `json:"member_seq"`
	// History: found | not-kept | ahead | epoch-mismatch | no-root
	History     string `json:"history"`
	RootMatch   *bool  `json:"root_match"`   // nil when the Leader's root for MemberSeq is not available
	PoIRebuilds *bool  `json:"poi_rebuilds"` // nil likewise
	LiveNow     bool   `json:"live_now"`     // the leaf is in the tree now
	Behind      int64  `json:"behind"`       // leader.seq - member_seq
	BelowFloor  bool   `json:"below_floor"`  // member_seq < leader.last_revoke: peers no longer accept that root
}

type verifyResponse struct {
	Leader  verifyLeader   `json:"leader"`
	Members []verifyResult `json:"members"`
}

func sameRoot(a, b wire.SignedRoot) bool {
	return a.Epoch == b.Epoch && a.Seq == b.Seq && a.Root == b.Root && a.LastRevoke == b.LastRevoke &&
		a.Time == b.Time && bytes.Equal(a.Sig, b.Sig)
}

// verifyMembers checks every member against the Leader's signed roots.
func (m *manager) verifyMembers(req verifyRequest) verifyResponse {
	type job struct {
		res    verifyResult
		signed *wire.SignedRoot // the Leader's root at member_seq, if available
		mem    verifyMember
	}
	jobs := make([]job, 0, len(req.Members))

	m.mu.Lock()
	lead := verifyLeader{Epoch: m.epoch, Seq: m.seq, Root: m.root.Root, LastRevoke: m.lastRevoke,
		Trimmed: m.trimmed, HistoryFrom: m.trimmed + 1}
	if len(m.history) == 0 { // e.g. right after a restart: only the current root
		lead.HistoryFrom = m.seq
	}
	for _, mem := range req.Members {
		r := verifyResult{Name: mem.Name, Role: mem.Role, SpiffeID: mem.SpiffeID, Serial: mem.Serial,
			Leaf: mem.Leaf, MemberSeq: mem.Root.Seq}
		if mem.Leaf != "" {
			r.LiveNow = m.tree.Has(mem.Leaf)
		}
		var signed *wire.SignedRoot
		switch s := mem.Root.Seq; {
		case s == 0 || mem.Root.Epoch == "":
			r.History = "no-root"
		case mem.Root.Epoch != m.epoch:
			r.History = "epoch-mismatch"
		case s > m.seq:
			r.History = "ahead"
		case s == m.seq:
			cp := m.root
			signed = &cp
		case s > m.trimmed && s-1-m.trimmed < uint64(len(m.history)):
			cp := m.history[s-1-m.trimmed].Root
			if cp.Seq == s {
				signed = &cp
			}
		}
		if r.History == "" {
			if signed != nil {
				r.History = "found"
			} else {
				r.History = "not-kept"
			}
		}
		if r.History != "no-root" && r.History != "epoch-mismatch" {
			r.Behind = int64(m.seq) - int64(mem.Root.Seq)
			r.BelowFloor = mem.Root.Seq < m.lastRevoke
		}
		jobs = append(jobs, job{res: r, signed: signed, mem: mem})
	}
	m.mu.Unlock()

	// rebuilding the roots needs no lock
	out := verifyResponse{Leader: lead, Members: make([]verifyResult, 0, len(jobs))}
	for _, j := range jobs {
		if j.signed != nil {
			match := sameRoot(j.mem.Root, *j.signed)
			rebuilds := j.mem.Leaf != "" && vcer.Verify(j.signed.Root, j.mem.Leaf, j.mem.Proof)
			j.res.RootMatch, j.res.PoIRebuilds = &match, &rebuilds
		}
		out.Members = append(out.Members, j.res)
	}
	return out
}

func (m *manager) handleVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxVerifyBody)
	var req verifyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "bad request: "+err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, http.StatusOK, m.verifyMembers(req))
}
