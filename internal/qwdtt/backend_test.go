package qwdtt

import (
	"context"
	"testing"
)

type fakeRunner struct{ calls int }

func TestAddPeerKeepalive(t *testing.T) {
	const base = "wg set wdtt0 peer key allowed-ips 10.66.66.3/32"
	for seconds, want := range map[int]string{-1: base, 0: base, 25: base + " persistent-keepalive 25"} {
		runner := &recordingRunner{}
		wg := WGBackend{Runner: runner, Interface: "wdtt0", PeerKeepaliveSeconds: seconds}
		if err := wg.AddPeer(context.Background(), "key", "10.66.66.3"); err != nil {
			t.Fatal(err)
		}
		if len(runner.commands) != 1 || runner.commands[0] != want {
			t.Errorf("keepalive %d: got %q, want %q", seconds, runner.commands, want)
		}
	}
}

func (f *fakeRunner) Run(context.Context, string, ...string) error { f.calls++; return nil }

func TestBackendDryRun(t *testing.T) {
	runner := &fakeRunner{}
	err := (Backend{Runner: runner, DryRun: true}).Apply(context.Background(), RoutingConfig{Mode: RouteAll}, "10.66.66.2/32", "10.66.66.1")
	if err != nil {
		t.Fatal(err)
	}
	if runner.calls != 0 {
		t.Fatalf("dry run executed %d commands", runner.calls)
	}
}
