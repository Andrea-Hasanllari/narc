package otprobe

import (
	"context"
	"encoding/binary"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---- the safety contract, asserted rather than commented ------------------

// Rule 1: read-only. Every request narc sends must be an identification or
// status read. This checks the actual bytes, because a comment saying "we never
// write" is one edit away from being untrue and nobody re-reads it.
func TestRequestsAreReadOnly(t *testing.T) {
	// Modbus function codes that write. If any of these ever appears as the
	// function byte of narc's request, something has gone badly wrong.
	writeFns := map[byte]string{
		0x05: "write single coil", 0x06: "write single register",
		0x0F: "write multiple coils", 0x10: "write multiple registers",
		0x16: "mask write register", 0x17: "read/write multiple registers",
		0x08: "diagnostics (can restart comms)",
	}

	req := modbusIdentityRequest()
	if len(req) < 9 {
		t.Fatalf("modbus request is too short to inspect: %x", req)
	}
	fn := req[7]
	if name, bad := writeFns[fn]; bad {
		t.Fatalf("modbus request uses function 0x%02X (%s) — narc must never write to a device", fn, name)
	}
	if fn != 0x2B || req[8] != 0x0E {
		t.Errorf("modbus request is not Read Device Identification (0x2B/0x0E): fn=0x%02X mei=0x%02X", fn, req[8])
	}

	// EtherNet/IP: only ListIdentity (0x63) is acceptable here. SendRRData
	// (0x6F) can carry arbitrary CIP service requests, including writes.
	enip := enipListIdentity()
	if cmd := binary.LittleEndian.Uint16(enip[0:2]); cmd != 0x0063 {
		t.Errorf("EtherNet/IP command = 0x%04X, want ListIdentity 0x0063", cmd)
	}
	if l := binary.LittleEndian.Uint16(enip[2:4]); l != 0 {
		t.Errorf("EtherNet/IP request carries %d bytes of data; ListIdentity must carry none", l)
	}

	// OPC UA: the transport HELLO only. Anything beginning OPN/MSG would be
	// opening a session and reading the address space.
	ua := opcuaHello()
	if string(ua[0:3]) != "HEL" {
		t.Errorf("OPC UA request starts %q, want HEL — narc must not open a session", ua[0:3])
	}
}

// Rule 1, second half: no caller can make narc send bytes of its own choosing.
// The request functions take no arguments, so there is no channel for it.
func TestRequestsTakeNoCallerInput(t *testing.T) {
	for name, p := range map[string]prober{"modbus": probers[502], "enip": probers[44818], "opcua": probers[4840]} {
		a, b := p.request(), p.request()
		if string(a) != string(b) {
			t.Errorf("%s: request is not deterministic, so something is influencing it", name)
		}
	}
}

// Rule 2: one connection, one request, one reply, close. A device with a
// single-session limit must get its session straight back.
func TestProbeOpensOneConnectionAndSendsOneRequest(t *testing.T) {
	var mu sync.Mutex
	var conns, requests int

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	// handled closes when the server has seen the client hang up. Waiting on it
	// instead of sleeping keeps the assertion deterministic under parallel test
	// load, where a fixed sleep is a coin toss.
	handled := make(chan struct{})
	go func() {
		c, err := ln.Accept()
		if err != nil {
			close(handled)
			return
		}
		mu.Lock()
		conns++
		mu.Unlock()
		go func() {
			defer close(handled)
			defer c.Close()
			buf := make([]byte, 512)
			_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
			for {
				n, err := c.Read(buf)
				if n > 0 {
					mu.Lock()
					requests++
					mu.Unlock()
					c.Write(modbusIdentityReply())
				}
				if err != nil {
					return
				}
			}
		}()
		// Any further connection is a contract violation; count it.
		for {
			extra, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns++
			mu.Unlock()
			extra.Close()
		}
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	probers[port] = probers[502] // speak modbus to the test listener
	defer delete(probers, port)

	r, err := Probe(context.Background(), "127.0.0.1", port, DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	if !r.Spoke {
		t.Fatalf("probe did not parse the reply: %+v", r)
	}

	select {
	case <-handled:
	case <-time.After(5 * time.Second):
		t.Fatal("server never saw the connection close")
	}
	mu.Lock()
	defer mu.Unlock()
	if conns != 1 {
		t.Errorf("opened %d connections, want exactly 1", conns)
	}
	if requests != 1 {
		t.Errorf("sent %d requests on the connection, want exactly 1", requests)
	}
}

// A port narc has no read-only probe for must be refused, never guessed at.
// Sending Modbus to an unknown port is how a tool ends up poking something it
// does not understand.
func TestProbeRefusesUnknownPorts(t *testing.T) {
	if _, err := Probe(context.Background(), "127.0.0.1", 80, DefaultOptions()); err == nil {
		t.Error("probing port 80 was accepted")
	}
	if _, ok := Supported(80); ok {
		t.Error("Supported(80) = true")
	}
	if name, ok := Supported(502); !ok || name != "modbus" {
		t.Errorf("Supported(502) = %q,%v", name, ok)
	}
}

// ---- decoding ------------------------------------------------------------

func modbusIdentityReply() []byte {
	objs := []struct {
		id  byte
		val string
	}{{0x00, "narc-demo"}, {0x01, "FakePLC-1000"}, {0x02, "v1.2"}}

	pdu := []byte{0x2B, 0x0E, 0x01, 0x01, 0x00, 0x00, byte(len(objs))}
	for _, o := range objs {
		pdu = append(pdu, o.id, byte(len(o.val)))
		pdu = append(pdu, o.val...)
	}
	b := make([]byte, 0, 7+len(pdu))
	b = binary.BigEndian.AppendUint16(b, 1)
	b = binary.BigEndian.AppendUint16(b, 0)
	b = binary.BigEndian.AppendUint16(b, uint16(len(pdu)+1))
	b = append(b, 0xFF)
	return append(b, pdu...)
}

// The object list starts seven bytes into the PDU. Counting six made every
// identity decode as an empty vendor string — a real bug, caught by the demo
// PLC rather than by reading, so it is pinned here.
func TestDecodeModbusIdentity(t *testing.T) {
	id, fault, ok := decodeModbus(modbusIdentityReply())
	if !ok {
		t.Fatal("a well-formed identity reply was not recognised")
	}
	if fault != "" {
		t.Errorf("fault = %q, want none", fault)
	}
	for _, want := range []string{"vendor=narc-demo", "product=FakePLC-1000", "revision=v1.2"} {
		if !strings.Contains(id, want) {
			t.Errorf("identity %q is missing %q", id, want)
		}
	}
}

// The most valuable answer this package produces: the device is alive and
// speaking, and telling you the fault is behind it.
func TestDecodeModbusException(t *testing.T) {
	pdu := []byte{0x2B | 0x80, 0x0B}
	b := make([]byte, 0, 9)
	b = binary.BigEndian.AppendUint16(b, 1)
	b = binary.BigEndian.AppendUint16(b, 0)
	b = binary.BigEndian.AppendUint16(b, uint16(len(pdu)+1))
	b = append(b, 0xFF)
	b = append(b, pdu...)

	id, fault, ok := decodeModbus(b)
	if !ok {
		t.Fatal("an exception reply must still count as speaking the protocol")
	}
	if id != "" {
		t.Errorf("identity = %q on an exception reply", id)
	}
	if !strings.Contains(fault, "0x0B") || !strings.Contains(fault, "gateway") {
		t.Errorf("fault %q should name the code and explain it", fault)
	}
}

// Something else listening on 502 must not be reported as a Modbus device.
func TestDecodeModbusRejectsNonModbus(t *testing.T) {
	if _, _, ok := decodeModbus([]byte("HTTP/1.1 200 OK\r\n\r\n")); ok {
		t.Error("an HTTP response was accepted as Modbus")
	}
	if _, _, ok := decodeModbus([]byte{0x00}); ok {
		t.Error("a one-byte reply was accepted as Modbus")
	}
}

func TestDecodeOPCUA(t *testing.T) {
	ack := append([]byte("ACKF"), make([]byte, 24)...)
	if _, _, ok := decodeOPCUA(ack); !ok {
		t.Error("an ACK was not recognised")
	}
	err := append([]byte("ERRF"), make([]byte, 24)...)
	binary.LittleEndian.PutUint32(err[8:12], 0x80020000)
	_, fault, ok := decodeOPCUA(err)
	if !ok || fault == "" {
		t.Errorf("an ERR reply should be recognised as a fault: ok=%v fault=%q", ok, fault)
	}
	if _, _, ok := decodeOPCUA([]byte("hello there")); ok {
		t.Error("arbitrary text was accepted as OPC UA")
	}
}

// A device's own strings are attacker-influenced in exactly the way a service
// banner is — finding ㉑ was escape-sequence injection from a banner into
// narc's own output, and this is the same surface.
func TestIdentityStringsAreSanitised(t *testing.T) {
	evil := "\x1b[31mRED\x1b[0m\x07"
	pdu := []byte{0x2B, 0x0E, 0x01, 0x01, 0x00, 0x00, 1, 0x00, byte(len(evil))}
	pdu = append(pdu, evil...)
	b := make([]byte, 0, 7+len(pdu))
	b = binary.BigEndian.AppendUint16(b, 1)
	b = binary.BigEndian.AppendUint16(b, 0)
	b = binary.BigEndian.AppendUint16(b, uint16(len(pdu)+1))
	b = append(b, 0xFF)
	b = append(b, pdu...)

	id, _, ok := decodeModbus(b)
	if !ok {
		t.Fatal("reply not decoded")
	}
	if strings.ContainsAny(id, "\x1b\x07") {
		t.Errorf("control characters survived into narc's output: %q", id)
	}
	if !strings.Contains(id, "RED") {
		t.Errorf("sanitising removed the printable text too: %q", id)
	}
}

// A hostile device could answer with a length that runs past the buffer. narc
// must not panic on it.
func TestDecodersSurviveTruncatedAndOverlongFields(t *testing.T) {
	cases := [][]byte{
		{},
		{0x00, 0x01},
		// claims an object length far beyond the buffer
		{0x00, 0x01, 0x00, 0x00, 0x00, 0x05, 0xFF, 0x2B, 0x0E, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0xFF},
	}
	for _, c := range cases {
		func() {
			defer func() {
				if p := recover(); p != nil {
					t.Errorf("decodeModbus panicked on %x: %v", c, p)
				}
			}()
			decodeModbus(c)
		}()
		func() {
			defer func() {
				if p := recover(); p != nil {
					t.Errorf("decodeENIP panicked on %x: %v", c, p)
				}
			}()
			decodeENIP(c)
		}()
		func() {
			defer func() {
				if p := recover(); p != nil {
					t.Errorf("decodeOPCUA panicked on %x: %v", c, p)
				}
			}()
			decodeOPCUA(c)
		}()
	}
}

func FuzzDecoders(f *testing.F) {
	f.Add(modbusIdentityReply())
	f.Add(append([]byte("ACKF"), make([]byte, 24)...))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		decodeModbus(b)
		decodeENIP(b)
		decodeOPCUA(b)
	})
}
