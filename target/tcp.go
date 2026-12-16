package main

import (
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
)

const (
	defaultTCPAddr = ":9090"

	tcpMagic0     = 0xAF
	tcpMagic1     = 0x5C
	tcpVersion    = 1
	tcpHeaderSize = 6

	tcpTypePing      = 0x01
	tcpTypeEcho      = 0x02
	tcpTypeStore     = 0x03
	tcpTypePong      = 0x81
	tcpTypeEchoResp  = 0x82
	tcpTypeStoreResp = 0x83
	tcpTypeError     = 0xFF
)

// serveTCPAddr listens on addr and serves the demo binary protocol until the
// listener is closed.
func serveTCPAddr(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	defer ln.Close()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go handleTCPConn(conn)
	}
}

// handleTCPConn processes frames on one connection until EOF or an error.
// Panics are recovered per connection and simply close the connection without
// sending a reply.
func handleTCPConn(conn net.Conn) {
	defer conn.Close()
	defer func() {
		if rec := recover(); rec != nil {
			log.Printf("tcp panic recovered: %v", rec)
		}
	}()

	// BUG(intentional): no read deadline is set on the connection. A frame
	// whose length field claims more bytes than are sent makes the handler
	// block in io.ReadFull forever.
	for {
		header := make([]byte, tcpHeaderSize)
		if _, err := io.ReadFull(conn, header); err != nil {
			return
		}
		if header[0] != tcpMagic0 || header[1] != tcpMagic1 || header[2] != tcpVersion {
			_ = writeTCPFrame(conn, tcpTypeError, []byte("bad header"))
			return
		}
		typ := header[3]
		length := int(binary.BigEndian.Uint16(header[4:6]))
		payload := make([]byte, length)
		if _, err := io.ReadFull(conn, payload); err != nil {
			return
		}

		switch typ {
		case tcpTypePing:
			if err := writeTCPFrame(conn, tcpTypePong, nil); err != nil {
				return
			}

		case tcpTypeEcho:
			// BUG(intentional): the payload is copied into a fixed [512]byte
			// buffer. For length > 512 the slice expression buf[:length]
			// panics, the panic is recovered above, and the connection is
			// closed without a reply.
			var buf [512]byte
			n := copy(buf[:length], payload)
			if err := writeTCPFrame(conn, tcpTypeEchoResp, buf[:n]); err != nil {
				return
			}

		case tcpTypeStore:
			// BUG(intentional): payload[0] panics when length == 0; the panic
			// is recovered above and the connection is closed without a reply.
			_ = payload[0]
			if err := writeTCPFrame(conn, tcpTypeStoreResp, []byte("OK")); err != nil {
				return
			}

		default:
			if err := writeTCPFrame(conn, tcpTypeError, []byte("unknown type")); err != nil {
				return
			}
		}
	}
}

// writeTCPFrame writes one protocol frame with the standard header.
func writeTCPFrame(w io.Writer, typ byte, payload []byte) error {
	frame := make([]byte, tcpHeaderSize+len(payload))
	frame[0] = tcpMagic0
	frame[1] = tcpMagic1
	frame[2] = tcpVersion
	frame[3] = typ
	binary.BigEndian.PutUint16(frame[4:6], uint16(len(payload)))
	copy(frame[tcpHeaderSize:], payload)
	_, err := w.Write(frame)
	return err
}
