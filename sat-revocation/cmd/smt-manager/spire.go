package main

// SPIRE <-> SMT synchronisation for the Leader's nestedA-server.
//
// SPIRE -> tree (immediately):
//   - smt-manager follows the server's JSON log file. Audit lines report every
//     admin change (BanAgent, DeleteAgent = evict, BatchDeleteEntry,
//     BatchUpdateEntry, ...) the moment it succeeds, and the DEBUG line
//     "Signed X509 SVID" reports every issued workload SVID with its serial,
//     registration entry, entry revision and requesting agent.
//   - ban    -> the agent's Agent-SVID leaves and the workload leaves it
//               fetched are revoked; the agent can no longer register
//   - evict  -> the agent's Agent-SVID leaves are revoked (it may re-attest)
//   - entry deleted / changed -> the workload leaves issued under that entry
//               (or that entry revision) are revoked
//   - every -spire-resync a full snapshot (agent list + entry show over the
//     admin socket) is reconciled against the tree as a safety net.
//
// Registration (SPIRE -> tree admission): a holder may only register an SVID
// SPIRE currently stands behind: an attested, not banned agent; a workload
// SVID whose registration entry still exists at the revision it was issued
// under, requested by an agent that is not banned.
//
// Tree -> SPIRE: an identity revoked at the Leader is revoked in SPIRE too so
// SPIRE stops issuing for it (agent: ban; workload: its entries are removed
// and kept here to be recreated on unrevoke). Certificate-level revocation
// has no SPIRE counterpart.
//
// SVIDs SPIRE issued that were not registered within registerGrace (holder
// down, link down) are listed in State.Spire.Unregistered: they cannot be
// used (peers require a PoI) but the gap is visible.
//
// Lock order: manager.mu, then spireSync.mu. Tree changes (which write
// telemetry and so read spireSync state) never run while spireSync.mu is held.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"satrev/wire"
)

const registerGrace = 15 * time.Second

type cliFunc func(args ...string) ([]byte, error)

// execCLI runs "spire-server <cmd> <subcmd> -socketPath socket <args...>".
func execCLI(bin, socket string) cliFunc {
	return func(args ...string) ([]byte, error) {
		full := append(append(append([]string{}, args[:2]...), "-socketPath", socket), args[2:]...)
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		var out, errb bytes.Buffer
		cmd := exec.CommandContext(ctx, bin, full...)
		cmd.Stdout, cmd.Stderr = &out, &errb
		if err := cmd.Run(); err != nil {
			return nil, fmt.Errorf("spire-server %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(errb.String()+" "+out.String()))
		}
		return out.Bytes(), nil
	}
}

type issuance struct {
	Serial   string // %032X
	SpiffeID string
	EntryID  string
	AgentID  string
	Revision int64
	Issued   time.Time
	NotAfter time.Time
}

type spireAgent struct {
	ID       string
	Banned   bool
	Serial   string // %032X of its current Agent-SVID
	NotAfter time.Time
}

type spireEntry struct {
	ID, SpiffeID, ParentID string
	Selectors              []string // "type:value"
	X509TTL, JWTTTL        int64
	DNS                    []string
	Hint                   string
	Downstream, Admin      bool
	Revision               int64
}

type snapshot struct {
	At      time.Time // when fetching started
	Agents  map[string]*spireAgent
	Entries map[string]*spireEntry
}

type spireSync struct {
	m       *manager
	cli     cliFunc
	logPath string
	logMax  int64
	started time.Time
	kick    chan struct{}

	logMu   sync.Mutex // serialises reading the log file
	offset  int64
	partial []byte

	mu         sync.Mutex
	snap       *snapshot
	issued     map[string]*issuance     // serial -> issuance (workload SVIDs)
	latest     map[string]string        // entry ID -> serial of its newest SVID
	agentSeen  map[string]time.Time     // Agent-SVID serial -> first seen in a snapshot
	removed    map[string][]*spireEntry // workload ID -> entries removed by an identity revocation
	lastChange time.Time                // last SPIRE change applied from the log
	lastSync   time.Time
	events     int
	lastEvent  string
	lastErr    string
}

func newSpireSync(m *manager, cli cliFunc, logPath string, logMax int64) *spireSync {
	return &spireSync{m: m, cli: cli, logPath: logPath, logMax: logMax, started: time.Now(),
		kick: make(chan struct{}, 1), issued: map[string]*issuance{}, latest: map[string]string{},
		agentSeen: map[string]time.Time{}, removed: map[string][]*spireEntry{}}
}

func (s *spireSync) run(resync time.Duration) {
	go func() {
		for ; ; time.Sleep(250 * time.Millisecond) {
			s.followOnce()
		}
	}()
	t := time.NewTicker(resync)
	for {
		s.refresh()
		select {
		case <-t.C:
		case <-s.kick:
		}
	}
}

func (s *spireSync) poke() {
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

func (s *spireSync) setError(msg string) {
	s.mu.Lock()
	s.lastErr = time.Now().UTC().Format("15:04:05 ") + msg
	s.mu.Unlock()
}

// ---- full snapshot + reconcile -------------------------------------------

type flexInt int64 // proto JSON encodes int64 as a string

func (f *flexInt) UnmarshalJSON(b []byte) error {
	v, err := strconv.ParseInt(strings.Trim(string(b), `"`), 10, 64)
	*f = flexInt(v)
	return err
}

type idJSON struct {
	TrustDomain string `json:"trust_domain"`
	Path        string `json:"path"`
}

func (i idJSON) String() string { return "spiffe://" + i.TrustDomain + i.Path }

func decToHex(dec string) string {
	n, ok := new(big.Int).SetString(dec, 10)
	if !ok {
		return dec
	}
	return fmt.Sprintf("%032X", n)
}

func (s *spireSync) fetch() (*snapshot, error) {
	snap := &snapshot{At: time.Now(), Agents: map[string]*spireAgent{}, Entries: map[string]*spireEntry{}}
	out, err := s.cli("agent", "list", "-output", "json")
	if err != nil {
		return nil, err
	}
	var al struct {
		Agents []struct {
			ID      idJSON  `json:"id"`
			Banned  bool    `json:"banned"`
			Serial  string  `json:"x509svid_serial_number"`
			Expires flexInt `json:"x509svid_expires_at"`
		} `json:"agents"`
	}
	if err := json.Unmarshal(out, &al); err != nil {
		return nil, fmt.Errorf("agent list: %v", err)
	}
	for _, a := range al.Agents {
		snap.Agents[a.ID.String()] = &spireAgent{ID: a.ID.String(), Banned: a.Banned, Serial: decToHex(a.Serial),
			NotAfter: time.Unix(int64(a.Expires), 0)}
	}
	if out, err = s.cli("entry", "show", "-output", "json"); err != nil {
		return nil, err
	}
	var el struct {
		Entries []struct {
			ID        string `json:"id"`
			SpiffeID  idJSON `json:"spiffe_id"`
			ParentID  idJSON `json:"parent_id"`
			Selectors []struct {
				Type  string `json:"type"`
				Value string `json:"value"`
			} `json:"selectors"`
			X509TTL    int64    `json:"x509_svid_ttl"`
			JWTTTL     int64    `json:"jwt_svid_ttl"`
			DNS        []string `json:"dns_names"`
			Hint       string   `json:"hint"`
			Downstream bool     `json:"downstream"`
			Admin      bool     `json:"admin"`
			Revision   flexInt  `json:"revision_number"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(out, &el); err != nil {
		return nil, fmt.Errorf("entry show: %v", err)
	}
	for _, e := range el.Entries {
		se := &spireEntry{ID: e.ID, SpiffeID: e.SpiffeID.String(), ParentID: e.ParentID.String(), X509TTL: e.X509TTL,
			JWTTTL: e.JWTTTL, DNS: e.DNS, Hint: e.Hint, Downstream: e.Downstream, Admin: e.Admin, Revision: int64(e.Revision)}
		for _, sel := range e.Selectors {
			se.Selectors = append(se.Selectors, sel.Type+":"+sel.Value)
		}
		snap.Entries[e.ID] = se
	}
	return snap, nil
}

// refresh takes a full snapshot and reconciles the tree against it.
func (s *spireSync) refresh() error {
	snap, err := s.fetch()
	if err != nil {
		s.setError(err.Error())
		log.Printf("SPIRE snapshot: %v", err)
		return err
	}
	s.m.mu.Lock()
	defer s.m.mu.Unlock()
	s.mu.Lock()
	if s.snap != nil && snap.At.Before(s.snap.At) {
		s.mu.Unlock()
		return nil // a newer snapshot is already in place
	}
	s.snap, s.lastSync = snap, time.Now()
	for _, a := range snap.Agents {
		if _, ok := s.agentSeen[a.Serial]; !ok {
			s.agentSeen[a.Serial] = snap.At
		}
	}
	now := time.Now()
	for serial, iss := range s.issued {
		if now.After(iss.NotAfter.Add(time.Minute)) {
			delete(s.issued, serial)
		}
	}
	for serial, seen := range s.agentSeen {
		if now.Sub(seen) > 48*time.Hour {
			delete(s.agentSeen, serial)
		}
	}
	revoke := s.reconcileLocked(snap)
	again := s.lastChange.After(snap.At) // a change arrived while we were fetching
	s.mu.Unlock()
	s.revokeAll(revoke)
	if again {
		s.poke()
	}
	return nil
}

type leafRevocation struct{ leaf, why string }

func (s *spireSync) revokeAll(rs []leafRevocation) {
	for _, r := range rs {
		s.m.revokeLeafLocked(r.leaf, r.why)
	}
	if len(rs) > 0 {
		s.m.writeTelemetryLocked()
	}
}

// reconcileLocked lists live leaves SPIRE no longer stands behind. Leaves
// registered after the snapshot started are skipped (their SPIRE state may
// be newer than the snapshot).
func (s *spireSync) reconcileLocked(snap *snapshot) []leafRevocation {
	var out []leafRevocation
	for leaf, info := range s.m.live {
		if !info.Registered.Before(snap.At) {
			continue
		}
		if why := s.problemLocked(info, snap); why != "" {
			out = append(out, leafRevocation{leaf, why})
		}
	}
	sort.Slice(out, func(a, b int) bool { return out[a].leaf < out[b].leaf })
	return out
}

// problemLocked says why SPIRE no longer stands behind a leaf ("" if it does).
func (s *spireSync) problemLocked(info *wire.LeafInfo, snap *snapshot) string {
	if info.Kind == "agent" {
		a := snap.Agents[info.SpiffeID]
		switch {
		case a == nil:
			return "SPIRE: agent evicted (no longer attested)"
		case a.Banned:
			return "SPIRE: agent banned"
		}
		return ""
	}
	if a := snap.Agents[info.AgentID]; a != nil && a.Banned {
		return "SPIRE: issuing agent banned"
	}
	if info.EntryID == "" {
		if !hasEntry(snap, info.SpiffeID) {
			return "SPIRE: no registration entry for this SPIFFE ID"
		}
		return ""
	}
	e := snap.Entries[info.EntryID]
	switch {
	case e == nil:
		return "SPIRE: registration entry deleted"
	case e.SpiffeID != info.SpiffeID || e.Revision != info.Revision:
		return "SPIRE: registration entry changed"
	}
	return ""
}

func hasEntry(snap *snapshot, id string) bool {
	for _, e := range snap.Entries {
		if e.SpiffeID == id {
			if p := snap.Agents[e.ParentID]; p == nil || !p.Banned {
				return true
			}
		}
	}
	return false
}

// ---- server log follower -------------------------------------------------

type logLine struct {
	Time       time.Time `json:"time"`
	Msg        string    `json:"msg"`
	Type       string    `json:"type"`
	Method     string    `json:"method"`
	Status     string    `json:"status"`
	SpiffeID   string    `json:"spiffe_id"`
	EntryID    string    `json:"entry_id"`
	Serial     string    `json:"serial_num"`
	Revision   flexInt   `json:"revision_number"`
	CallerID   string    `json:"caller_id"`
	Expiration string    `json:"expiration"`
}

var watched = [][]byte{[]byte(`Signed X509 SVID`), []byte(`"BanAgent"`), []byte(`"DeleteAgent"`),
	[]byte(`"BatchDeleteEntry"`), []byte(`"BatchUpdateEntry"`), []byte(`"BatchCreateEntry"`), []byte(`"AttestAgent"`)}

// followOnce reads what the server appended since the last call and applies it.
func (s *spireSync) followOnce() {
	if s.logPath == "" {
		return
	}
	s.logMu.Lock()
	defer s.logMu.Unlock()
	f, err := os.Open(s.logPath)
	if err != nil {
		s.setError("server log: " + err.Error())
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return
	}
	if st.Size() < s.offset { // truncated
		s.offset, s.partial = 0, nil
	}
	if st.Size() == s.offset {
		// all consumed: keep the file small (SPIRE appends with O_APPEND, so
		// it simply continues at the new end)
		if s.logMax > 0 && st.Size() > s.logMax && len(s.partial) == 0 {
			if os.Truncate(s.logPath, 0) == nil {
				s.offset = 0
			}
		}
		return
	}
	f.Seek(s.offset, io.SeekStart)
	data, _ := io.ReadAll(io.LimitReader(f, 16<<20))
	s.offset += int64(len(data))
	buf := append(s.partial, data...)
	cut := bytes.LastIndexByte(buf, '\n')
	if cut < 0 {
		s.partial = buf
		return
	}
	s.partial = append([]byte(nil), buf[cut+1:]...)
	var lines []logLine
	for _, raw := range bytes.Split(buf[:cut], []byte{'\n'}) {
		interesting := false
		for _, w := range watched {
			if bytes.Contains(raw, w) {
				interesting = true
				break
			}
		}
		if !interesting {
			continue
		}
		var l logLine
		if json.Unmarshal(raw, &l) == nil {
			lines = append(lines, l)
		}
	}
	if len(lines) > 0 {
		s.apply(lines)
	}
}

func (s *spireSync) apply(lines []logLine) {
	s.m.mu.Lock()
	defer s.m.mu.Unlock()
	s.mu.Lock()
	var revoke []leafRevocation
	changed := false
	for _, l := range lines {
		r, c := s.eventLocked(l)
		revoke = append(revoke, r...)
		changed = changed || c
	}
	s.mu.Unlock()
	s.revokeAll(revoke)
	if changed {
		s.m.writeTelemetryLocked()
	}
}

// eventLocked applies one log line; returns leaves to revoke and whether a
// SPIRE change was seen. Lines from before smt-manager started are history:
// they only feed the issuance records (the snapshot holds SPIRE's state).
func (s *spireSync) eventLocked(l logLine) ([]leafRevocation, bool) {
	if l.Msg == "Signed X509 SVID" && l.Method == "BatchNewX509SVID" && l.Serial != "" {
		exp, _ := time.Parse(time.RFC3339, l.Expiration)
		iss := &issuance{Serial: decToHex(l.Serial), SpiffeID: l.SpiffeID, EntryID: l.EntryID, AgentID: l.CallerID,
			Revision: int64(l.Revision), Issued: l.Time, NotAfter: exp}
		s.issued[iss.Serial] = iss
		if prev := s.issued[s.latest[iss.EntryID]]; prev == nil || !prev.Issued.After(iss.Issued) {
			s.latest[iss.EntryID] = iss.Serial
		}
		return nil, false
	}
	if l.Type != "audit" || l.Status != "success" {
		return nil, false
	}
	if l.Time.Before(s.started.Truncate(time.Second)) {
		return nil, false
	}
	var out []leafRevocation
	match := func(pred func(*wire.LeafInfo) bool, why string) {
		for leaf, info := range s.m.live {
			if pred(info) {
				out = append(out, leafRevocation{leaf, why})
			}
		}
	}
	switch l.Method {
	case "BanAgent":
		if s.snap != nil {
			a := s.snap.Agents[l.SpiffeID]
			if a == nil {
				a = &spireAgent{ID: l.SpiffeID}
				s.snap.Agents[l.SpiffeID] = a
			}
			a.Banned = true
		}
		match(func(i *wire.LeafInfo) bool { return i.Kind == "agent" && i.SpiffeID == l.SpiffeID }, "SPIRE: agent banned")
		match(func(i *wire.LeafInfo) bool { return i.Kind == "workload" && i.AgentID == l.SpiffeID }, "SPIRE: issuing agent banned")
	case "DeleteAgent":
		if s.snap != nil {
			delete(s.snap.Agents, l.SpiffeID)
		}
		// leaves of a re-attestation after the evict are not affected
		limit := l.Time.Add(time.Second)
		match(func(i *wire.LeafInfo) bool {
			return i.Kind == "agent" && i.SpiffeID == l.SpiffeID && i.Registered.Before(limit)
		}, "SPIRE: agent evicted")
	case "BatchDeleteEntry":
		if s.snap != nil {
			delete(s.snap.Entries, l.EntryID)
		}
		match(func(i *wire.LeafInfo) bool { return i.Kind == "workload" && i.EntryID == l.EntryID }, "SPIRE: registration entry deleted")
		if s.snap != nil {
			match(func(i *wire.LeafInfo) bool {
				return i.Kind == "workload" && i.EntryID == "" && !hasEntry(s.snap, i.SpiffeID)
			}, "SPIRE: no registration entry for this SPIFFE ID")
		}
	case "BatchUpdateEntry":
		if s.snap != nil {
			if e := s.snap.Entries[l.EntryID]; e != nil {
				e.Revision = -1 // unknown until the next snapshot
			}
		}
		match(func(i *wire.LeafInfo) bool { return i.Kind == "workload" && i.EntryID == l.EntryID }, "SPIRE: registration entry changed")
	}
	s.events++
	s.lastEvent = strings.Join(strings.Fields(fmt.Sprintf("%s %s %s %s", l.Time.UTC().Format("15:04:05"), l.Method, l.SpiffeID, l.EntryID)), " ")
	s.lastChange = time.Now()
	s.poke()
	sort.Slice(out, func(a, b int) bool { return out[a].leaf < out[b].leaf })
	return out, true
}

// ---- registration admission ----------------------------------------------

// prepare makes sure the log is read up to now and the snapshot knows the
// identity about to register (called without the tree lock).
func (s *spireSync) prepare(kind, id, serial string) {
	s.followOnce()
	s.mu.Lock()
	need := s.snap == nil
	if !need {
		if kind == "agent" {
			need = s.snap.Agents[id] == nil
		} else if iss := s.issued[serial]; iss != nil {
			e := s.snap.Entries[iss.EntryID]
			need = e == nil || e.Revision < 0 || s.snap.Agents[iss.AgentID] == nil
		} else {
			need = !hasEntry(s.snap, id)
		}
	}
	s.mu.Unlock()
	if need {
		s.refresh()
	}
}

// admitLocked decides whether SPIRE stands behind the SVID (manager.mu held).
// code 0 = admitted; the issuance carries where SPIRE issued it.
func (s *spireSync) admitLocked(kind, id, serial string) (issuance, int, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.snap == nil {
		return issuance{}, 503, "SPIRE state not available yet"
	}
	if kind == "agent" {
		a := s.snap.Agents[id]
		switch {
		case a == nil:
			return issuance{}, 403, "agent not attested in SPIRE (evicted?)"
		case a.Banned:
			return issuance{}, 403, "agent banned in SPIRE"
		}
		return issuance{}, 0, ""
	}
	iss := s.issued[serial]
	if iss == nil {
		// issuance not in the log we have read (e.g. issued before the log was
		// truncated): fall back to the identity having a usable entry
		if !hasEntry(s.snap, id) {
			return issuance{}, 403, "no registration entry for this SPIFFE ID in SPIRE"
		}
		return issuance{}, 0, ""
	}
	e := s.snap.Entries[iss.EntryID]
	switch {
	case iss.SpiffeID != id:
		return issuance{}, 403, "SPIFFE ID does not match SPIRE's issuance record"
	case e == nil:
		return issuance{}, 403, "registration entry deleted in SPIRE"
	case e.Revision != iss.Revision || e.SpiffeID != id:
		return issuance{}, 403, "registration entry changed in SPIRE since this SVID was issued"
	}
	if a := s.snap.Agents[iss.AgentID]; a != nil && a.Banned {
		return issuance{}, 403, "issuing agent banned in SPIRE"
	}
	return *iss, 0, ""
}

// ---- tree -> SPIRE -------------------------------------------------------

// revokeIdentity makes SPIRE stop issuing for an identity revoked at the Leader.
func (s *spireSync) revokeIdentity(id string) error {
	if strings.HasPrefix(id, s.m.agentPrefix) {
		if _, err := s.cli("agent", "ban", "-spiffeID", id); err != nil {
			return err
		}
		log.Printf("SPIRE: agent %s banned", id)
		return nil
	}
	if err := s.refresh(); err != nil {
		return err
	}
	s.mu.Lock()
	var entries []*spireEntry
	for _, e := range s.snap.Entries {
		if e.SpiffeID == id {
			entries = append(entries, e)
		}
	}
	s.mu.Unlock()
	var errs []error
	for _, e := range entries {
		if _, err := s.cli("entry", "delete", "-entryID", e.ID); err != nil {
			errs = append(errs, err)
			continue
		}
		s.mu.Lock()
		s.removed[id] = append(s.removed[id], e)
		s.mu.Unlock()
		log.Printf("SPIRE: entry %s (%s, parent %s) removed", e.ID, id, e.ParentID)
	}
	return errors.Join(errs...)
}

// unrevokeIdentity undoes revokeIdentity: evict = SPIRE's unban (the agent
// re-attests when it restarts); removed entries are created again.
func (s *spireSync) unrevokeIdentity(id string) error {
	if strings.HasPrefix(id, s.m.agentPrefix) {
		if err := s.refresh(); err != nil {
			return err
		}
		s.mu.Lock()
		a := s.snap.Agents[id]
		s.mu.Unlock()
		if a == nil || !a.Banned {
			return nil
		}
		if _, err := s.cli("agent", "evict", "-spiffeID", id); err != nil {
			return err
		}
		log.Printf("SPIRE: agent %s evicted (unbanned; it re-attests when restarted)", id)
		return nil
	}
	s.mu.Lock()
	entries := s.removed[id]
	s.mu.Unlock()
	if len(entries) == 0 {
		// nothing kept to recreate: fine only if SPIRE still has an entry
		if err := s.refresh(); err != nil {
			return err
		}
		s.mu.Lock()
		ok := hasEntry(s.snap, id)
		s.mu.Unlock()
		if !ok {
			return fmt.Errorf("no registration entry for %s in SPIRE and none kept to recreate: "+
				"create it with spire-server entry create (SPIRE issues nothing until then)", id)
		}
		return nil
	}
	var errs []error
	var left []*spireEntry
	for _, e := range entries {
		args := []string{"entry", "create", "-parentID", e.ParentID, "-spiffeID", e.SpiffeID}
		for _, sel := range e.Selectors {
			args = append(args, "-selector", sel)
		}
		if e.X509TTL > 0 {
			args = append(args, "-x509SVIDTTL", strconv.FormatInt(e.X509TTL, 10))
		}
		if e.JWTTTL > 0 {
			args = append(args, "-jwtSVIDTTL", strconv.FormatInt(e.JWTTTL, 10))
		}
		for _, d := range e.DNS {
			args = append(args, "-dns", d)
		}
		if e.Hint != "" {
			args = append(args, "-hint", e.Hint)
		}
		if e.Downstream {
			args = append(args, "-downstream")
		}
		if e.Admin {
			args = append(args, "-admin")
		}
		if _, err := s.cli(args...); err != nil {
			errs = append(errs, err)
			left = append(left, e)
			continue
		}
		log.Printf("SPIRE: entry for %s (parent %s) recreated", id, e.ParentID)
	}
	s.mu.Lock()
	if len(left) > 0 {
		s.removed[id] = left
	} else {
		delete(s.removed, id)
	}
	s.mu.Unlock()
	s.poke()
	return errors.Join(errs...)
}

// ---- status ----------------------------------------------------------------

// statusLocked builds State.Spire (manager.mu held).
func (s *spireSync) statusLocked() *wire.SpireStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := &wire.SpireStatus{LastSync: s.lastSync, Events: s.events, LastEvent: s.lastEvent, LastError: s.lastErr,
		Banned: []string{}, Suspended: []string{}, Unregistered: []wire.Issued{}}
	for id := range s.removed {
		st.Suspended = append(st.Suspended, id)
	}
	sort.Strings(st.Suspended)
	if s.snap == nil {
		return st
	}
	st.Agents, st.Entries = len(s.snap.Agents), len(s.snap.Entries)
	now := time.Now()
	for _, a := range s.snap.Agents {
		if a.Banned {
			st.Banned = append(st.Banned, a.ID)
			continue
		}
		seen := s.agentSeen[a.Serial]
		if _, ok := s.m.registered[a.Serial]; ok || seen.IsZero() || now.Sub(seen) < registerGrace || now.After(a.NotAfter) {
			continue
		}
		if _, revoked := s.m.revokedIDs[a.ID]; revoked {
			continue
		}
		st.Unregistered = append(st.Unregistered, wire.Issued{Kind: "agent", SpiffeID: a.ID, Serial: a.Serial,
			Issued: seen, NotAfter: a.NotAfter})
	}
	// Per entry: the newest SVID past registerGrace that is still valid and not
	// registered, unless a newer SVID of that entry is registered. Not only the
	// latest issuance: with short TTLs (30 s, rotated about every 10 s) the
	// agent replaces an SVID before registerGrace has passed, so the latest one
	// is never old enough while the holder is down.
	newestReg := map[string]time.Time{} // entry ID -> issue time of its newest registered SVID
	for serial, iss := range s.issued {
		if _, ok := s.m.registered[serial]; ok && iss.Issued.After(newestReg[iss.EntryID]) {
			newestReg[iss.EntryID] = iss.Issued
		}
	}
	pick := map[string]*issuance{}
	for serial, iss := range s.issued {
		e := s.snap.Entries[iss.EntryID]
		if e == nil || now.Sub(iss.Issued) < registerGrace || now.After(iss.NotAfter) {
			continue
		}
		if _, ok := s.m.registered[serial]; ok || !iss.Issued.After(newestReg[iss.EntryID]) {
			continue
		}
		if _, revoked := s.m.revokedIDs[iss.SpiffeID]; revoked {
			continue
		}
		if a := s.snap.Agents[iss.AgentID]; a != nil && a.Banned {
			continue
		}
		if p := pick[iss.EntryID]; p == nil || iss.Issued.After(p.Issued) {
			pick[iss.EntryID] = iss
		}
	}
	for entryID, iss := range pick {
		st.Unregistered = append(st.Unregistered, wire.Issued{Kind: "workload", SpiffeID: iss.SpiffeID, Serial: iss.Serial,
			EntryID: entryID, AgentID: iss.AgentID, Issued: iss.Issued, NotAfter: iss.NotAfter})
	}
	sort.Strings(st.Banned)
	sort.Slice(st.Unregistered, func(a, b int) bool { return st.Unregistered[a].SpiffeID < st.Unregistered[b].SpiffeID })
	return st
}
