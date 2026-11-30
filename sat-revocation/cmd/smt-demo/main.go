// Command smt-demo is an OFFLINE SIMULATION: it takes certificate files
// saved from the nestedA member satellites and walks through the TANET
// §3.2/§3.3 flow entirely inside this program (its own tree, its own
// "broadcast", its own verification). It does not talk to smt-manager or the
// satnodes, so it says nothing about the running system's revocation state;
// use scripts/satctl.py (status / matrix / check) for that.
//
//  1. every satellite's SVID is registered as a leaf H(SVID DER), one change
//     per update; already-registered satellites update their own PoI locally
//  2. every satellite verifies every peer (peer cert + peer PoI vs local root)
//  3. one certificate is revoked; the others update their PoI and root, and
//     the revoked satellite's old PoI no longer verifies
//
// Input: the DER files written by scripts/collect-svids.sh.
//
//	go run ./cmd/smt-demo -dir svids -revoke agent3
package main

import (
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"satrev/vcer"
)

type satellite struct {
	name     string
	spiffeID string
	serial   string
	notAfter time.Time
	cert     *x509.Certificate
	leaf     string
	// state kept on the satellite itself (paper §3.3 Step 2/3)
	poi        vcer.PoI
	root       string
	registered bool
}

func short(h string) string {
	if h == "" {
		return "(empty)"
	}
	return h[:16]
}

func main() {
	dir := flag.String("dir", "svids", "directory with agentN.der files from collect-svids.sh")
	revoke := flag.String("revoke", "agent3", "satellite whose SVID is revoked in step 3")
	leaves := flag.Bool("leaves", false, "only build the tree and print '<sat> <serial> <leaf stored in tree>' per satellite")
	flag.Parse()

	sats, err := load(*dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}

	if *leaves {
		tree := vcer.NewTree()
		for _, s := range sats {
			tree.Apply(vcer.Op{Leaf: vcer.LeafHash(s.cert.Raw)})
		}
		// read the values back out of the tree's node table
		for _, s := range sats {
			fmt.Printf("%s %s %s\n", s.name, s.serial, tree.LeafAt(vcer.LeafHash(s.cert.Raw)))
		}
		return
	}

	fmt.Println("SIMULATION: the tree, the updates and the verifications below all run inside smt-demo,")
	fmt.Println("starting from an empty tree. It does NOT reflect the running system (revocations made")
	fmt.Println("there are not seen here); use scripts/satctl.py status / matrix / check for that.")
	fmt.Printf("\n== 0. Input: SVID files saved from the deployment (%s, see collect-svids.sh)\n", *dir)
	fmt.Printf("%-7s %-45s %-12s %-20s %s\n", "sat", "SPIFFE ID", "serial", "not after (UTC)", "leaf = sha256(DER)")
	for _, s := range sats {
		fmt.Printf("%-7s %-45s %-12s %-20s %s\n", s.name, s.spiffeID, s.serial[:8]+"..",
			s.notAfter.UTC().Format("01-02 15:04:05"), s.leaf)
	}

	tree := vcer.NewTree()
	seq := 0
	// broadcast delivers one single-change update to every registered satellite
	// (Leader -> Agent -> Workload); each one updates only its own PoI.
	broadcast := func(c vcer.Change, skip string) {
		for _, s := range sats {
			if !s.registered || s.name == skip {
				continue
			}
			if err := vcer.ApplyChange(s.leaf, &s.poi, c); err != nil {
				fail("%s: PoI update failed: %v", s.name, err)
			}
			s.root = tree.Root()
			if !vcer.Verify(s.root, s.leaf, s.poi) {
				fail("%s: own PoI does not verify after update %d", s.name, seq)
			}
		}
	}

	fmt.Println("\n== 1. (simulated) Registration: one leaf per update, PoIs updated locally")
	for _, s := range sats {
		c, ok := tree.Apply(vcer.Op{Leaf: s.leaf})
		if !ok {
			fail("%s: duplicate leaf", s.name)
		}
		seq++
		broadcast(c, s.name)
		s.poi, s.root, s.registered = c.Proof.Clone(), tree.Root(), true
		fmt.Printf("update #%d  add %-7s leaf %s..  -> root %s..\n", seq, s.name, short(s.leaf), short(tree.Root()))
	}

	fmt.Println("\n   PoI held by each satellite (siblings listed only when non-empty):")
	for _, s := range sats {
		truth := tree.Path(s.leaf)
		same := s.poi.Bitmap == truth.Bitmap && strings.Join(s.poi.Siblings, ",") == strings.Join(truth.Siblings, ",")
		b, _ := json.Marshal(s.poi)
		fmt.Printf("   %-7s siblings=%d  bytes=%4d  verifies=%v  equals-server-PoI=%v\n",
			s.name, len(s.poi.Siblings), len(b), vcer.Verify(s.root, s.leaf, s.poi), same)
	}

	fmt.Println("\n== 2. (simulated) Local mutual verification (row verifies column: peer cert + peer PoI vs own root)")
	matrix(sats, "")

	target := find(sats, *revoke)
	if target == nil {
		fail("unknown satellite %q", *revoke)
	}
	oldRoot := tree.Root()
	fmt.Printf("\n== 3. (simulated) Revoke %s (serial %s..)\n", target.name, target.serial[:8])
	c, _ := tree.Apply(vcer.Op{Leaf: target.leaf, Revoke: true})
	seq++
	// the compromised satellite ignores the update and keeps its old PoI
	broadcast(c, target.name)
	fmt.Printf("update #%d  revoke %s -> root %s.. (was %s..)\n", seq, target.name, short(tree.Root()), short(oldRoot))
	fmt.Printf("   %s's old PoI rebuilds root %s.. -> matches new root: %v\n", target.name,
		short(vcer.CalcPathRoot(target.leaf, target.poi, 0, false)), vcer.Verify(tree.Root(), target.leaf, target.poi))
	fmt.Printf("   non-membership proof of %s against new root: %v\n", target.name,
		vcer.CalcPathRoot(target.leaf, tree.Path(target.leaf), 0, true) == tree.Root())
	matrix(sats, target.name)
}

// matrix prints who accepts whom. The revoked satellite still presents its
// old certificate and old PoI, as an attacker holding its key would.
func matrix(sats []*satellite, revoked string) {
	fmt.Printf("   %-8s", "")
	for _, p := range sats {
		fmt.Printf("%-8s", p.name)
	}
	fmt.Println()
	for _, v := range sats {
		if v.name == revoked {
			continue // a revoked satellite's own view is irrelevant
		}
		fmt.Printf("   %-8s", v.name)
		for _, p := range sats {
			mark := "-"
			if p != v {
				leaf := vcer.LeafHash(p.cert.Raw) // computed from the presented certificate
				if vcer.Verify(v.root, leaf, p.poi) {
					mark = "OK"
				} else {
					mark = "REJECT"
				}
			}
			fmt.Printf("%-8s", mark)
		}
		fmt.Println()
	}
}

func load(dir string) ([]*satellite, error) {
	files, err := filepath.Glob(filepath.Join(dir, "agent*.der"))
	if err != nil || len(files) == 0 {
		return nil, fmt.Errorf("no agent*.der files in %s (run scripts/collect-svids.sh)", dir)
	}
	sort.Strings(files)
	var out []*satellite
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		certs, err := x509.ParseCertificates(raw) // leaf followed by the intermediate CA
		if err != nil || len(certs) == 0 {
			return nil, fmt.Errorf("%s: %v", f, err)
		}
		leaf := certs[0]
		id := ""
		if len(leaf.URIs) > 0 {
			id = leaf.URIs[0].String()
		}
		out = append(out, &satellite{
			name:     strings.TrimSuffix(filepath.Base(f), ".der"),
			spiffeID: id,
			serial:   fmt.Sprintf("%032X", leaf.SerialNumber), // SPIRE serials are 128-bit
			notAfter: leaf.NotAfter,
			cert:     leaf,
			leaf:     vcer.LeafHash(leaf.Raw),
		})
	}
	return out, nil
}

func find(sats []*satellite, name string) *satellite {
	for _, s := range sats {
		if s.name == name {
			return s
		}
	}
	return nil
}

func fail(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "error: "+format+"\n", a...)
	os.Exit(1)
}
