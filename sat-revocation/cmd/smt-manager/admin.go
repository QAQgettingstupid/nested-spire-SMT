package main

// Separation of the member API and the Leader-only admin API.
//
// The member API (ISL, :9090) only lets satellites register their own SVID
// (with proof of possession) and read proofs, updates and state. It has no
// handler that can revoke or unrevoke anything.
//
// /v1/revoke and /v1/unrevoke are served only on a unix socket created inside
// the smt-manager container (mode 0600, owned by smt-manager's user, not
// bind-mounted anywhere). Member satellites run in other containers with their
// own network and filesystem: they can neither reach nor see it. The Leader's
// operator uses it by running smt-manager's admin client inside the Leader:
//
//	docker exec nested-spire-smt-manager-1 /opt/sat/bin/smt-manager admin revoke -spiffe-id <id>
//	docker exec nested-spire-smt-manager-1 /opt/sat/bin/smt-manager admin revoke -leaf <H(SVID)>
//	docker exec nested-spire-smt-manager-1 /opt/sat/bin/smt-manager admin unrevoke -spiffe-id <id>
//	docker exec nested-spire-smt-manager-1 /opt/sat/bin/smt-manager admin state
//	docker exec -i nested-spire-smt-manager-1 /opt/sat/bin/smt-manager admin verify < members.json
//
// "verify" (read-only, see verify.go) checks member status files against the
// roots the Leader signed. The request is read from stdin because the
// smt-manager container cannot see the members' status files: check-smt.sh
// collects them on the VM host and pipes them in.

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"satrev/wire"
)

const defaultAdminSocket = "/run/smt-admin/admin.sock"

// memberMux is everything reachable over the ISL.
func (m *manager) memberMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/register", m.handleRegister)
	mux.HandleFunc("/v1/poi", m.handlePoI)
	mux.HandleFunc("/v1/updates", m.handleUpdates)
	mux.HandleFunc("/v1/state", m.handleState)
	return mux
}

// adminMux is served only on the Leader-local admin socket.
func (m *manager) adminMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/revoke", m.handleRevoke)
	mux.HandleFunc("/v1/unrevoke", m.handleUnrevoke)
	mux.HandleFunc("/v1/state", m.handleState)
	mux.HandleFunc("/v1/poi", m.handlePoI)       // read-only, for operator cross-checks
	mux.HandleFunc("/v1/verify", m.handleVerify) // read-only: members vs the Leader's signed roots (check-smt.sh)
	return mux
}

// listenAdmin creates the admin socket, accessible to its owner only.
func listenAdmin(path string) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	os.Chmod(filepath.Dir(path), 0700)
	os.Remove(path) // stale socket from a previous run
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0600); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

// runAdminClient is "smt-manager admin ...": it talks to the admin socket of
// the smt-manager running in the same container (i.e. on the Leader).
func runAdminClient(args []string) int {
	usage := func() int {
		fmt.Fprintln(os.Stderr, `usage: smt-manager admin [-socket path] <command>
  revoke   -spiffe-id <id>   revoke an identity (current + future SVIDs; also in SPIRE)
  revoke   -leaf <H(SVID)>   revoke one certificate
  unrevoke -spiffe-id <id>   lift an identity revocation
  state                      print the Leader state (JSON)
  poi      -leaf <H(SVID)>   print the Leader's current PoI for a leaf (JSON)
  verify                     read {"members": [<satnode status>, ...]} from stdin and check each
                             member's root and PoI against the root the Leader signed at its seq (JSON)`)
		return 2
	}
	fs := flag.NewFlagSet("admin", flag.ContinueOnError)
	socket := fs.String("socket", defaultAdminSocket, "admin API unix socket")
	if fs.Parse(args) != nil || fs.NArg() < 1 {
		return usage()
	}
	cmd, rest := fs.Arg(0), fs.Args()[1:]
	sub := flag.NewFlagSet(cmd, flag.ContinueOnError)
	id := sub.String("spiffe-id", "", "SPIFFE ID")
	leaf := sub.String("leaf", "", "leaf value H(SVID)")
	if sub.Parse(rest) != nil {
		return usage()
	}
	client := &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", *socket)
		}}}
	var resp *http.Response
	var err error
	switch cmd {
	case "revoke", "unrevoke":
		if (*id == "") == (*leaf == "") || (cmd == "unrevoke" && *id == "") {
			return usage()
		}
		body, _ := json.Marshal(wire.RevokeRequest{Leaf: *leaf, SpiffeID: *id})
		resp, err = client.Post("http://leader/v1/"+cmd, "application/json", bytes.NewReader(body))
	case "state":
		resp, err = client.Get("http://leader/v1/state")
	case "poi":
		if *leaf == "" {
			return usage()
		}
		resp, err = client.Get("http://leader/v1/poi?leaf=" + url.QueryEscape(*leaf))
	case "verify":
		body, rerr := io.ReadAll(io.LimitReader(os.Stdin, maxVerifyBody+1))
		if rerr != nil {
			fmt.Fprintln(os.Stderr, "reading stdin:", rerr)
			return 1
		}
		resp, err = client.Post("http://leader/v1/verify", "application/json", bytes.NewReader(body))
	default:
		return usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "admin API:", err)
		return 1
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	os.Stdout.Write(out)
	if e := resp.Header.Get("X-Spire-Error"); e != "" {
		fmt.Fprintln(os.Stderr, "SPIRE:", e)
	}
	if resp.StatusCode >= 300 {
		fmt.Fprintf(os.Stderr, "HTTP %d\n", resp.StatusCode)
		return 1
	}
	return 0
}
