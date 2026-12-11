package qwdtt

import (
	"net"
	"strings"
	"testing"
	"time"
)

func TestWrapRoundTrip(t *testing.T) {
	key, _ := DeriveWrapKey("secret")
	src := []byte("wireguard datagram")
	wire, err := WrapPacket(key, src, WrapConfig{SSRC: 42, PayloadType: 111, PaddingMax: 8}, NewWrapState())
	if err != nil {
		t.Fatal(err)
	}
	dst := make([]byte, 128)
	n, err := UnwrapPacket(key, wire, dst)
	if err != nil {
		t.Fatal(err)
	}
	if string(dst[:n]) != string(src) {
		t.Fatalf("payload mismatch")
	}
}

func TestWrapReplayAllowsReorderingAndRejectsDuplicates(t *testing.T) {
	key, _ := DeriveWrapKey("secret")
	state := NewWrapState()
	first, _ := WrapPacket(key, []byte("first"), WrapConfig{SSRC: 1}, state)
	second, _ := WrapPacket(key, []byte("second"), WrapConfig{SSRC: 1}, state)
	var replay wrapReplay
	if !replay.accept(second) || !replay.accept(first) || replay.accept(first) || replay.accept(second) {
		t.Fatal("replay filter did not allow reordering or reject duplicates")
	}
}

func TestInvalidEndpointDoesNotBlockAnother(t *testing.T) {
	key, _ := DeriveWrapKey("secret")
	l, err := newWrappedListener(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, []wrapIdentity{{id: "one", key: key}}, NewLogBook())
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	bad, err := net.Dial("udp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer bad.Close()
	if _, err = bad.Write([]byte("invalid")); err != nil {
		t.Fatal(err)
	}
	good, err := net.Dial("udp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer good.Close()
	wire, err := WrapPacket(key, []byte("GETCONF_RAW:device|secret"), WrapConfig{SSRC: 1}, NewWrapState())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = good.Write(wire); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		pc, _, _, err := l.AcceptRaw()
		if pc != nil {
			_ = pc.Close()
		}
		result <- err
	}()
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("invalid endpoint blocked valid client")
	}
}

func TestStaleDTLSPacketDoesNotClaimEndpoint(t *testing.T) {
	key, _ := DeriveWrapKey("secret")
	logs := NewLogBook()
	l, err := newWrappedListener(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, []wrapIdentity{{id: "one", key: key}}, logs)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	client, err := net.Dial("udp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	state := NewWrapState()
	send := func(payload []byte) {
		wire, e := WrapPacket(key, payload, WrapConfig{SSRC: 1}, state)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = client.Write(wire); e != nil {
			t.Fatal(e)
		}
	}
	send([]byte{0x17, 0xfe, 0xfd})
	deadline := time.Now().Add(2 * time.Second)
	for {
		found := false
		for _, entry := range logs.Snapshot() {
			if strings.Contains(entry.Message, "initial payload discarded") {
				found = true
				break
			}
		}
		if found {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("stale packet was not discarded")
		}
		time.Sleep(5 * time.Millisecond)
	}
	hello := make([]byte, 14)
	hello[0], hello[13] = 0x16, 0x01
	send(hello)
	result := make(chan error, 1)
	go func() {
		pc, _, e := l.Accept()
		if pc != nil {
			_ = pc.Close()
		}
		result <- e
	}()
	select {
	case e := <-result:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("new handshake blocked by stale endpoint")
	}
}
