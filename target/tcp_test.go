package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func tcpPipe(t *testing.T) (client net.Conn, server net.Conn) {
	t.Helper()
	client, server = net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	if err := client.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("set client deadline: %v", err)
	}
	if err := server.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("set server deadline: %v", err)
	}
	go handleTCPConn(server)
	return client, server
}

func encodeTestFrame(typ byte, payload []byte) []byte {
	frame := make([]byte, tcpHeaderSize+len(payload))
	frame[0] = tcpMagic0
	frame[1] = tcpMagic1
	frame[2] = tcpVersion
	frame[3] = typ
	binary.BigEndian.PutUint16(frame[4:6], uint16(len(payload)))
	copy(frame[6:], payload)
	return frame
}

func readTestFrame(t *testing.T, conn net.Conn) (typ byte, payload []byte) {
	t.Helper()
	header := make([]byte, tcpHeaderSize)
	if _, err := io.ReadFull(conn, header); err != nil {
		t.Fatalf("read header: %v", err)
	}
	if header[0] != tcpMagic0 || header[1] != tcpMagic1 || header[2] != tcpVersion {
		t.Fatalf("bad response header: % x", header)
	}
	typ = header[3]
	length := int(binary.BigEndian.Uint16(header[4:6]))
	payload = make([]byte, length)
	if _, err := io.ReadFull(conn, payload); err != nil {
		t.Fatalf("read payload: %v", err)
	}
	return typ, payload
}

func writeAllTest(t *testing.T, conn net.Conn, data []byte) {
	t.Helper()
	if _, err := conn.Write(data); err != nil {
		t.Fatalf("write frame: %v", err)
	}
}

func TestTCPPing(t *testing.T) {
	client, _ := tcpPipe(t)
	writeAllTest(t, client, encodeTestFrame(tcpTypePing, nil))
	typ, payload := readTestFrame(t, client)
	if typ != tcpTypePong {
		t.Fatalf("type = 0x%02x, want 0x%02x", typ, tcpTypePong)
	}
	if len(payload) != 0 {
		t.Fatalf("payload = %q, want empty", payload)
	}
}

func TestTCPEchoSmall(t *testing.T) {
	client, _ := tcpPipe(t)
	writeAllTest(t, client, encodeTestFrame(tcpTypeEcho, []byte("hello")))
	typ, payload := readTestFrame(t, client)
	if typ != tcpTypeEchoResp {
		t.Fatalf("type = 0x%02x, want 0x%02x", typ, tcpTypeEchoResp)
	}
	if !bytes.Equal(payload, []byte("hello")) {
		t.Fatalf("payload = %q, want %q", payload, "hello")
	}
}

func TestTCPEchoOversizeDropsConnection(t *testing.T) {
	client, _ := tcpPipe(t)
	payload := bytes.Repeat([]byte{'A'}, 600)
	frame := encodeTestFrame(tcpTypeEcho, payload)
	if _, err := client.Write(frame); err != nil {
		// The server may close before the whole write completes on some
		// platforms, but on a pipe it consumes the frame before panicking.
		t.Logf("write frame: %v", err)
	}
	header := make([]byte, tcpHeaderSize)
	_, err := io.ReadFull(client, header)
	if err == nil {
		t.Fatal("expected connection drop with no reply, got a response header")
	}
	if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
		t.Fatalf("read error = %v, want EOF/closed", err)
	}
}

func TestTCPStoreEmptyDropsConnection(t *testing.T) {
	client, _ := tcpPipe(t)
	if _, err := client.Write(encodeTestFrame(tcpTypeStore, nil)); err != nil {
		t.Logf("write frame: %v", err)
	}
	header := make([]byte, tcpHeaderSize)
	_, err := io.ReadFull(client, header)
	if err == nil {
		t.Fatal("expected connection drop with no reply, got a response header")
	}
	if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
		t.Fatalf("read error = %v, want EOF/closed", err)
	}
}

func TestTCPBadMagicRepliesAndCloses(t *testing.T) {
	client, _ := tcpPipe(t)
	frame := encodeTestFrame(tcpTypePing, nil)
	frame[0] = 0x00
	writeAllTest(t, client, frame)

	typ, payload := readTestFrame(t, client)
	if typ != tcpTypeError {
		t.Fatalf("type = 0x%02x, want 0x%02x", typ, tcpTypeError)
	}
	if string(payload) != "bad header" {
		t.Fatalf("payload = %q, want %q", payload, "bad header")
	}

	// The server closes the connection after a bad header.
	buf := make([]byte, 1)
	if _, err := client.Read(buf); !errors.Is(err, io.EOF) {
		t.Fatalf("read after error reply = %v, want EOF", err)
	}
}
