// root-ca-keeper keeps the ground root CA from cutting short the
// certificates it signs for the Leader satellite.
//
// SPIRE cuts every certificate to its signer's expiry, and it switches to the
// next root CA only when the active one has 1/6 of its lifetime left. With
// the experiment lifetimes (root CA 336 min, intermediate CA 96 min) the root
// would sign during its last 96 -> 56 min, so the intermediate CA (and
// root-agent's Agent-SVID) issued then would be shorter than 96 min.
//
// Rule, checked every -every through root-server's admin socket:
//
//	need = longest lifetime the root signs for the Leader + -margin
//	       (the largest X509-SVID TTL of the downstream registration entries,
//	       read from SPIRE, and at least -protect for root-agent's agent_ttl)
//	active root CA has <= need + -prepare-ahead left, no usable prepared CA -> prepare
//	active root CA has <= need left                                       -> activate the prepared CA
//
// So the active root CA always has more than the intermediate CA's full
// lifetime left when it signs. SPIRE itself prepares the next root CA at half
// its lifetime (168 min left), long before; the prepared CA is in the trust
// bundle from then on, so members already trust it when it starts signing.
//
//	root-ca-keeper -socket /spire/api/api.sock -protect 96m
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

var (
	socket       = flag.String("socket", "/spire/api/api.sock", "root-server admin API socket")
	cli          = flag.String("cli", "/opt/spire/bin/spire-server", "spire-server binary")
	protect      = flag.Duration("protect", 0, "lifetime to protect besides the downstream entries (root-agent's agent_ttl)")
	margin       = flag.Duration("margin", time.Minute, "extra time on top of the protected lifetime")
	prepareAhead = flag.Duration("prepare-ahead", 10*time.Minute, "prepare the next root CA this long before it is needed (if SPIRE has not yet)")
	minPrepared  = flag.Duration("min-prepared", 5*time.Minute, "a root CA prepared here is activated only after it has been in the bundle this long")
	every        = flag.Duration("every", 10*time.Second, "check interval")
	timeout      = flag.Duration("timeout", 30*time.Second, "timeout of one spire-server call")
	statusEvery  = flag.Duration("status-every", 10*time.Minute, "log the root CA state at least this often")
)

type authority struct {
	ID        string `json:"authority_id"`
	ExpiresAt string `json:"expires_at"`
}

func (a *authority) expiry() time.Time {
	s, _ := strconv.ParseInt(a.ExpiresAt, 10, 64)
	return time.Unix(s, 0)
}

func (a *authority) usable() bool { return a != nil && a.ID != "" }

func left(a *authority) time.Duration { return time.Until(a.expiry()).Truncate(time.Second) }

func short(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

// run executes "spire-server <cmd...> -socketPath <socket> <flags...>"; words
// is the number of command words in args.
func run(words int, args ...string) ([]byte, error) {
	full := append(append(append([]string{}, args[:words]...), "-socketPath", *socket), args[words:]...)
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	var out, errb bytes.Buffer
	cmd := exec.CommandContext(ctx, *cli, full...)
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("spire-server %s: %v: %s", strings.Join(args, " "), err,
			strings.TrimSpace(errb.String()+" "+out.String()))
	}
	return out.Bytes(), nil
}

type authorities struct {
	Active   *authority `json:"active"`
	Prepared *authority `json:"prepared"`
}

func show() (*authorities, error) {
	out, err := run(3, "localauthority", "x509", "show", "-output", "json")
	if err != nil {
		return nil, err
	}
	var st authorities
	if err := json.Unmarshal(out, &st); err != nil {
		return nil, fmt.Errorf("localauthority x509 show: %v", err)
	}
	if !st.Active.usable() {
		return nil, errors.New("no active X.509 authority")
	}
	return &st, nil
}

// downstreamTTL is the largest X509-SVID TTL of the downstream entries: the
// lifetime of the intermediate CAs this root signs.
func downstreamTTL() (time.Duration, error) {
	out, err := run(2, "entry", "show", "-downstream", "-output", "json")
	if err != nil {
		return 0, err
	}
	var r struct {
		Entries []struct {
			TTL json.Number `json:"x509_svid_ttl"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(out, &r); err != nil {
		return 0, fmt.Errorf("entry show: %v", err)
	}
	var max time.Duration
	for _, e := range r.Entries {
		if s, err := e.TTL.Int64(); err == nil && time.Duration(s)*time.Second > max {
			max = time.Duration(s) * time.Second
		}
	}
	return max, nil
}

func describe(st *authorities) string {
	s := fmt.Sprintf("active %s (%s left)", short(st.Active.ID), left(st.Active))
	if st.Prepared.usable() {
		s += fmt.Sprintf(", prepared %s (%s left)", short(st.Prepared.ID), left(st.Prepared))
	}
	return s
}

func main() {
	flag.Parse()
	log.SetPrefix("root-ca-keeper: ")
	log.Printf("activates the next root CA before the active one would cut short what it signs "+
		"(downstream entries' TTL, at least %s, + %s); check every %s", *protect, *margin, *every)

	seen := map[string]time.Time{} // prepared authority ID -> first seen
	var lastErr, lastNeed string
	var lastErrAt, lastStatus time.Time
	fail := func(err error) {
		if msg := err.Error(); msg != lastErr || time.Since(lastErrAt) > 5*time.Minute {
			log.Printf("ERROR %v", err)
			lastErr, lastErrAt = msg, time.Now()
		}
	}
	ok := func() {
		if lastErr != "" {
			log.Printf("recovered after: %s", lastErr)
			lastErr = ""
		}
	}

	for ; ; time.Sleep(*every) {
		st, err := show()
		if err != nil {
			fail(err)
			continue
		}
		ttl, err := downstreamTTL()
		if err != nil {
			fail(err)
			continue
		}
		if ttl < *protect {
			ttl = *protect
		}
		need := ttl + *margin
		if n := need.String(); n != lastNeed {
			log.Printf("protecting %s: the active root CA is replaced once it has <= %s left", ttl, need)
			lastNeed = n
		}
		if time.Since(lastStatus) > *statusEvery {
			log.Printf("%s", describe(st))
			lastStatus = time.Now()
		}
		rem := left(st.Active)
		if rem > need+*prepareAhead {
			ok()
			continue
		}
		p := st.Prepared
		if !p.usable() || !p.expiry().After(st.Active.expiry()) {
			if _, err := run(3, "localauthority", "x509", "prepare", "-output", "json"); err != nil {
				fail(fmt.Errorf("prepare (active root CA has %s left): %v", rem, err))
				continue
			}
			ok()
			if st2, err := show(); err == nil && st2.Prepared.usable() {
				seen[st2.Prepared.ID] = time.Now()
				log.Printf("prepared the next root CA: %s", describe(st2))
			}
			continue
		}
		if _, known := seen[p.ID]; !known {
			seen[p.ID] = time.Time{} // prepared by SPIRE (at half life) or before a restart: already propagated
		}
		if rem > need || time.Since(seen[p.ID]) < *minPrepared {
			ok()
			continue
		}
		if p.expiry().Sub(time.Now()) <= need {
			log.Printf("WARNING the prepared root CA has only %s left (<= %s): ca_ttl is too short for the downstream TTL", left(p), need)
		}
		if _, err := run(3, "localauthority", "x509", "activate", "-authorityID", p.ID, "-output", "json"); err != nil {
			fail(fmt.Errorf("activate %s: %v", short(p.ID), err))
			continue
		}
		ok()
		delete(seen, p.ID)
		if st2, err := show(); err == nil {
			log.Printf("activated the next root CA (old one had %s left): %s", rem, describe(st2))
		}
		lastStatus = time.Now()
	}
}
