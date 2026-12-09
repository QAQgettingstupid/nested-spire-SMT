// Command agent-supervisor is the entrypoint of the root-agent container.
//
// It starts spire-agent as a child process and keeps the container running,
// because root-agent owns the Leader satellite's network namespace
// (nestedA-server and smt-manager use network_mode: "service:root-agent").
// Restarting the container would leave those two on a namespace that no longer
// exists; restarting only the spire-agent process does not.
//
//   - SIGUSR1 ("kick", sent by the dashboard at the start of every pass with
//     docker kill -s USR1): stop spire-agent and start it again at once, so its
//     retry back-off starts from zero and it syncs while the ground link is up.
//   - spire-agent exits on its own (e.g. its Agent-SVID expired during a long
//     ground outage and re-attestation failed): start it again after
//     AGENT_RESTART_DELAY (default 30s), or at the next SIGUSR1.
//   - SIGTERM / SIGINT (docker stop): stop spire-agent and exit with status 0.
//
// Usage: agent-supervisor <command> [args...]
package main

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

const (
	defaultRestartDelay = 30 * time.Second
	// time spire-agent gets to exit after SIGTERM before it is killed
	// (same as docker restart -t 2 used before)
	stopTimeout = 2 * time.Second
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: agent-supervisor <command> [args...]")
		os.Exit(2)
	}
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, syscall.SIGTERM, syscall.SIGINT, syscall.SIGUSR1)
	lg := log.New(os.Stderr, "agent-supervisor: ", log.LstdFlags)
	os.Exit(supervise(os.Args[1:], restartDelay(lg), sigs, lg))
}

// restartDelay reads AGENT_RESTART_DELAY (a Go duration such as "30s").
func restartDelay(lg *log.Logger) time.Duration {
	v := os.Getenv("AGENT_RESTART_DELAY")
	if v == "" {
		return defaultRestartDelay
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < 0 {
		lg.Printf("ignoring AGENT_RESTART_DELAY=%q, using %s", v, defaultRestartDelay)
		return defaultRestartDelay
	}
	return d
}

// supervise runs argv until SIGTERM/SIGINT arrives on sigs and returns the
// exit status for the supervisor (0).
func supervise(argv []string, delay time.Duration, sigs <-chan os.Signal, lg *log.Logger) int {
	name := filepath.Base(argv[0])
	for {
		cmd := exec.Command(argv[0], argv[1:]...)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		kicked := false
		if err := cmd.Start(); err != nil {
			lg.Printf("cannot start %s: %v; trying again in %s or at the next kick", name, err, delay)
		} else {
			exited := make(chan error, 1)
			go func() { exited <- cmd.Wait() }()
			select {
			case err := <-exited:
				lg.Printf("%s exited (%v); starting it again in %s or at the next kick", name, status(err), delay)
			case s := <-sigs:
				stop(cmd, exited)
				if s != syscall.SIGUSR1 {
					lg.Printf("%v: %s stopped, exiting", s, name)
					return 0
				}
				lg.Printf("kick: %s stopped, starting it again now", name)
				kicked = true
			}
		}
		if kicked {
			continue
		}
		select {
		case <-time.After(delay):
		case s := <-sigs:
			if s != syscall.SIGUSR1 {
				lg.Printf("%v: exiting", s)
				return 0
			}
			lg.Printf("kick: starting %s now", name)
		}
	}
}

// stop sends SIGTERM and waits up to stopTimeout, then kills.
func stop(cmd *exec.Cmd, exited <-chan error) {
	_ = cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-exited:
	case <-time.After(stopTimeout):
		_ = cmd.Process.Kill()
		<-exited
	}
}

func status(err error) string {
	if err == nil {
		return "status 0"
	}
	return err.Error()
}
