package main

import (
	"bufio"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Helper processes. The test binary runs itself as
//   - a child that stands in for spire-agent (AGENT_SUP_CHILD=<file>): it
//     appends one line per start to <file>, then waits for SIGTERM (or exits
//     at once with status 1 when AGENT_SUP_CHILD_EXIT=1);
//   - a supervisor with the real signal handling (AGENT_SUP_MAIN=<file>).
func TestMain(m *testing.M) {
	if f := os.Getenv("AGENT_SUP_CHILD"); f != "" {
		runChild(f)
	}
	if f := os.Getenv("AGENT_SUP_MAIN"); f != "" {
		os.Unsetenv("AGENT_SUP_MAIN")
		sigs := make(chan os.Signal, 4)
		signal.Notify(sigs, syscall.SIGTERM, syscall.SIGINT, syscall.SIGUSR1)
		fmt.Println("ready")
		os.Setenv("AGENT_SUP_CHILD", f)
		os.Exit(supervise([]string{os.Args[0]}, time.Hour, sigs, log.New(io.Discard, "", 0)))
	}
	os.Exit(m.Run())
}

func runChild(file string) {
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGTERM)
	fh, err := os.OpenFile(file, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		os.Exit(3)
	}
	fmt.Fprintf(fh, "start %d\n", os.Getpid())
	fh.Close()
	if os.Getenv("AGENT_SUP_CHILD_EXIT") == "1" {
		os.Exit(1)
	}
	<-sigs
	os.Exit(0)
}

func starts(t *testing.T, file string) int {
	t.Helper()
	b, err := os.ReadFile(file)
	if os.IsNotExist(err) {
		return 0
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.Count(string(b), "start ")
}

func waitStarts(t *testing.T, file string, n int, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for starts(t, file) < n {
		if time.Now().After(deadline) {
			t.Fatalf("%d start(s) within %v, want %d", starts(t, file), within, n)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// in-process supervisor with a child helper; returns the signal channel and
// the supervisor's result
func startSupervise(t *testing.T, delay time.Duration, exitAtOnce bool) (string, chan os.Signal, chan int) {
	t.Helper()
	file := t.TempDir() + "/starts"
	t.Setenv("AGENT_SUP_CHILD", file)
	t.Setenv("GORACE", "atexit_sleep_ms=0")
	if exitAtOnce {
		t.Setenv("AGENT_SUP_CHILD_EXIT", "1")
	}
	sigs := make(chan os.Signal, 4)
	res := make(chan int, 1)
	go func() { res <- supervise([]string{os.Args[0]}, delay, sigs, log.New(io.Discard, "", 0)) }()
	return file, sigs, res
}

func wantExit0(t *testing.T, res chan int, within time.Duration) {
	t.Helper()
	select {
	case code := <-res:
		if code != 0 {
			t.Fatalf("supervisor returned %d, want 0", code)
		}
	case <-time.After(within):
		t.Fatalf("supervisor did not return within %v", within)
	}
}

// SIGUSR1 restarts the child at once; SIGTERM stops it and returns 0.
func TestKickRestartsChild(t *testing.T) {
	file, sigs, res := startSupervise(t, time.Hour, false)
	waitStarts(t, file, 1, 10*time.Second)
	sigs <- syscall.SIGUSR1
	waitStarts(t, file, 2, 3*time.Second)
	sigs <- syscall.SIGTERM
	wantExit0(t, res, 3*time.Second)
}

// A child that exits on its own is started again after the delay.
func TestRestartsAfterDelay(t *testing.T) {
	file, sigs, res := startSupervise(t, 200*time.Millisecond, true)
	waitStarts(t, file, 3, 10*time.Second)
	sigs <- syscall.SIGINT
	wantExit0(t, res, 3*time.Second)
}

// While waiting to restart, a kick starts the child at once.
func TestKickDuringDelay(t *testing.T) {
	file, sigs, res := startSupervise(t, time.Hour, true)
	waitStarts(t, file, 1, 10*time.Second)
	time.Sleep(100 * time.Millisecond) // child has exited, supervisor is waiting
	sigs <- syscall.SIGUSR1
	waitStarts(t, file, 2, 3*time.Second)
	sigs <- syscall.SIGTERM
	wantExit0(t, res, 3*time.Second)
}

// Real signals to a supervisor process: SIGUSR1 restarts the child, SIGTERM
// makes the supervisor exit with status 0 within 1 second.
func TestProcessSignals(t *testing.T) {
	file := t.TempDir() + "/starts"
	cmd := exec.Command(os.Args[0])
	// under go test -race the race runtime sleeps 1 s at exit: turn that off
	cmd.Env = append(os.Environ(), "AGENT_SUP_MAIN="+file, "GORACE=atexit_sleep_ms=0")
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill() }()
	ready := make(chan bool, 1)
	go func() {
		s := bufio.NewScanner(out)
		for s.Scan() {
			if s.Text() == "ready" {
				ready <- true
				break
			}
		}
		_, _ = io.Copy(io.Discard, out)
	}()
	select {
	case <-ready:
	case <-time.After(10 * time.Second):
		t.Fatal("supervisor not ready within 10s")
	}
	waitStarts(t, file, 1, 10*time.Second)
	if err := cmd.Process.Signal(syscall.SIGUSR1); err != nil {
		t.Fatal(err)
	}
	waitStarts(t, file, 2, 3*time.Second)
	sent := time.Now()
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("exit after SIGTERM: %v (want status 0)", err)
		}
		if d := time.Since(sent); d > time.Second {
			t.Fatalf("took %v to exit after SIGTERM (want < 1s)", d)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("did not exit within 3s of SIGTERM")
	}
}
