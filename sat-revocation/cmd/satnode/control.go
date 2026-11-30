package main

// Local control socket of the workload role, used by "satnode -role check":
// make this satellite connect to one peer right now (real mTLS + PoI
// exchange with the running node's own SVID, PoI and roots) and report both
// verdicts. It can only trigger such a connection; it cannot revoke anything.
//
//	docker exec -u 1001 nested-spire-satnode3-1 /opt/sat/bin/satnode -role check -peer agent1
//
// The socket lives in the satnode container's own /run/satnode (created by
// the root supervisor, owned by the workload user uid 1001, mode 0700),
// socket mode 0600.

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"time"
)

// checkResult is one on-demand connection from this satellite to a peer.
type checkResult struct {
	From       string  `json:"from"`
	To         string  `json:"to"`
	OK         bool    `json:"ok"`     // both sides accepted
	Mine       verdict `json:"mine"`   // this satellite's verdict on the peer
	Theirs     verdict `json:"theirs"` // the peer's verdict on this satellite
	PeerID     string  `json:"peer_id,omitempty"`
	PeerSerial string  `json:"peer_serial,omitempty"`
	MySerial   string  `json:"my_serial"`
	MySeq      uint64  `json:"my_root_seq"`
	Floor      uint64  `json:"my_revoke_floor"`
	Ms         int64   `json:"ms"`
}

func (n *node) serveControl(path string) {
	os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		n.logf("control socket: %v", err)
		return
	}
	os.Chmod(path, 0600)
	for {
		c, err := ln.Accept()
		if err != nil {
			continue
		}
		go func(c net.Conn) {
			defer c.Close()
			c.SetDeadline(time.Now().Add(60 * time.Second))
			var req struct {
				Peer string `json:"peer"`
			}
			if json.NewDecoder(bufio.NewReader(c)).Decode(&req) != nil || req.Peer == "" || req.Peer == *name {
				json.NewEncoder(c).Encode(map[string]string{"error": "bad request: need another satellite's name"})
				return
			}
			n.logf("check requested: connect to %s now", req.Peer)
			json.NewEncoder(c).Encode(n.connectPeer(req.Peer))
		}(c)
	}
}

// runCheck is "satnode -role check -peer X": ask the running workload role
// (same container) to connect to X once, print the result as JSON.
func runCheck() int {
	c, err := net.DialTimeout("unix", *ctlPath, 5*time.Second)
	if err != nil {
		fmt.Fprintln(os.Stderr, "satnode control socket:", err, "(is the workload role running? run as uid 1001)")
		return 2
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(60 * time.Second))
	json.NewEncoder(c).Encode(map[string]string{"peer": *probePeer})
	var out json.RawMessage
	if err := json.NewDecoder(c).Decode(&out); err != nil {
		fmt.Fprintln(os.Stderr, "no answer:", err)
		return 1
	}
	fmt.Println(string(out))
	return 0
}
