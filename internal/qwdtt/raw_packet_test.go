package qwdtt

import (
	"testing"
	"time"
)

func TestRawPacketMatchesIP(t *testing.T) {
	packet := make([]byte, 20)
	packet[0] = 0x45
	copy(packet[12:16], []byte{10, 66, 66, 2})
	if !rawPacketMatchesIP(packet, "10.66.66.2") {
		t.Fatal("valid source rejected")
	}
	if rawPacketMatchesIP(packet, "10.66.66.3") {
		t.Fatal("another profile's source accepted")
	}
	if rawPacketMatchesIP(packet[:15], "10.66.66.2") {
		t.Fatal("truncated packet accepted")
	}
	packet[0] = 0x44
	if rawPacketMatchesIP(packet, "10.66.66.2") {
		t.Fatal("invalid header accepted")
	}
}

func TestSelectRawWorkerSkipsInactiveAndRecovers(t *testing.T) {
	now := time.Now()
	old, fresh, other := &rawConn{}, &rawConn{}, &rawConn{}
	old.lastIn.Store(now.Add(-30 * time.Second).UnixNano())
	fresh.lastIn.Store(now.Add(-time.Second).UnixNano())
	other.lastIn.Store(now.Add(-2 * time.Second).UnixNano())
	workers := []*rawConn{old, fresh, other}
	if got := selectRawWorker(workers, 0, now); got != 1 {
		t.Fatalf("got %d, want active worker 1", got)
	}
	if got := selectRawWorker(workers, 2, now); got != 2 {
		t.Fatalf("got %d, want worker 2", got)
	}
	if got := selectRawWorker(workers, 0, now.Add(time.Minute)); got != 0 {
		t.Fatalf("all idle: got %d, want fallback 0", got)
	}
	old.lastIn.Store(now.UnixNano())
	if got := selectRawWorker(workers, 0, now); got != 0 {
		t.Fatalf("recovered worker: got %d, want 0", got)
	}
}
