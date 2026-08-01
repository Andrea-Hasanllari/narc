// Package otprobe asks an industrial device to identify itself, and reports
// what it said.
//
// "Port 502 is open" tells an operator nothing they didn't already know.
// "The PLC answers Modbus and returns exception 0x0B — gateway target device
// failed to respond" is a diagnosis, and no general-purpose tool says it.
//
// # The safety rules, and why each one exists
//
// This is the only part of narc that sends a protocol payload to plant
// equipment, and some PLCs and field devices are genuinely fragile: small
// connection tables, single-session limits, firmware that faults on unexpected
// input. A diagnostic tool that stops a production line has done more damage
// than the fault it was chasing. So:
//
//  1. **Read-only requests only.** Every probe here is an identification or
//     status read defined by its own protocol as having no side effects. There
//     is no code path in this package that writes a coil, a register, a tag or a
//     variable, and there must never be one. Diagnosis does not require writing,
//     and the moment narc can write it becomes a thing nobody is allowed to run.
//  2. **One connection, one request, then close.** No pipelining, no
//     reconnects, no retries. A device with a single-session limit gets its
//     session back immediately.
//  3. **Opt-in per run, never from `doctor`.** `doctor` takes no arguments and
//     its whole promise is that it is safe to run blind. It must never reach
//     this package.
//  4. **Rate-limited across devices**, so sweeping a cell does not arrive as a
//     burst at a shared gateway.
//  5. **Short timeouts.** A device that does not answer promptly is left alone
//     rather than held.
//
// If you are extending this, the test file asserts rules 1 and 2 structurally.
// Do not weaken them to make a new protocol fit.
package otprobe

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"
)

// Result is what a device said about itself.
type Result struct {
	IP       string `json:"ip"`
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
	// Spoke is true when the reply was well-formed for the protocol. A device
	// can speak the protocol and still report a fault, which is the interesting
	// case, so this is not the same as "healthy".
	Spoke bool `json:"spoke"`
	// Identity is whatever the device volunteered — vendor, model, revision.
	Identity string `json:"identity,omitempty"`
	// Fault is the device's own error response, decoded. This is the finding
	// worth having: a PLC that answers and reports "gateway target device failed
	// to respond" is telling you the fault is behind it, not in the network.
	Fault string `json:"fault,omitempty"`
	// Detail explains a non-answer: connection refused, timeout, or a reply that
	// wasn't this protocol at all.
	Detail  string        `json:"detail,omitempty"`
	Elapsed time.Duration `json:"elapsed_ns"`
}

// Options bounds the probe.
type Options struct {
	// Timeout for the whole exchange with one device.
	Timeout time.Duration
	// Pace is the minimum gap between devices, so a cell is not swept as a
	// burst. Applied by the caller between Probe calls.
	Pace time.Duration
}

func DefaultOptions() Options {
	return Options{Timeout: 2 * time.Second, Pace: 200 * time.Millisecond}
}

// prober is one protocol's identification exchange.
type prober struct {
	name string
	// request is the bytes to send. It is a fixed, read-only request built at
	// call time from no user input — there is deliberately no way for a caller
	// to supply arbitrary bytes to send to a PLC.
	request func() []byte
	// decode interprets the reply.
	decode func([]byte) (identity, fault string, ok bool)
}

// probers maps a port to the protocol narc will speak on it. A port with no
// entry is never sent anything.
var probers = map[int]prober{
	502:   {name: "modbus", request: modbusIdentityRequest, decode: decodeModbus},
	44818: {name: "ethernet-ip", request: enipListIdentity, decode: decodeENIP},
	4840:  {name: "opcua", request: opcuaHello, decode: decodeOPCUA},
}

// Supported reports whether narc will probe this port, and with what.
func Supported(port int) (string, bool) {
	p, ok := probers[port]
	if !ok {
		return "", false
	}
	return p.name, true
}

// SupportedPorts lists the ports this package knows how to speak.
func SupportedPorts() []int {
	out := make([]int, 0, len(probers))
	for p := range probers {
		out = append(out, p)
	}
	return out
}

// Probe performs one identification exchange. It opens a connection, sends one
// read-only request, reads one reply, and closes. That sequence is the safety
// contract and is deliberately not configurable.
func Probe(ctx context.Context, ip string, port int, o Options) (*Result, error) {
	p, ok := probers[port]
	if !ok {
		return nil, fmt.Errorf("narc does not speak anything on port %d", port)
	}
	if o.Timeout <= 0 {
		o.Timeout = DefaultOptions().Timeout
	}

	r := &Result{IP: ip, Port: port, Protocol: p.name}
	start := time.Now()
	defer func() { r.Elapsed = time.Since(start) }()

	d := net.Dialer{Timeout: o.Timeout}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		r.Detail = describeDialError(err)
		return r, nil
	}
	defer conn.Close()

	deadline := time.Now().Add(o.Timeout)
	_ = conn.SetDeadline(deadline)

	if _, err := conn.Write(p.request()); err != nil {
		r.Detail = "connected, but the device closed before it could be asked: " + err.Error()
		return r, nil
	}

	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil && n == 0 {
		if errors.Is(err, io.EOF) {
			r.Detail = "the device accepted the connection and closed it without answering — " +
				"something is listening on this port but it is not " + p.name
			return r, nil
		}
		r.Detail = "no answer within " + o.Timeout.String() +
			" — the port is open but nothing spoke " + p.name
		return r, nil
	}

	identity, fault, ok := p.decode(buf[:n])
	r.Spoke, r.Identity, r.Fault = ok, identity, fault
	if !ok {
		r.Detail = "answered, but not with valid " + p.name +
			" — the port is open and serving something else"
	}
	return r, nil
}

func describeDialError(err error) string {
	var ne net.Error
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return "not probed: narc's own budget ran out before the connection completed"
	case errors.As(err, &ne) && ne.Timeout():
		return "no response to the connection attempt — filtered, or the device is down"
	default:
		return "connection refused or unreachable: " + err.Error()
	}
}

// ---- Modbus/TCP -----------------------------------------------------------

// modbusIdentityRequest builds function code 0x2B / MEI type 0x0E, "Read Device
// Identification", basic category. It is defined by the Modbus spec as a read
// with no effect on the device's process image — the safest question in the
// protocol. Nothing here is caller-controlled.
func modbusIdentityRequest() []byte {
	// MBAP header: transaction, protocol, length, unit; then the PDU.
	pdu := []byte{
		0x2B, // function: Encapsulated Interface Transport
		0x0E, // MEI type: Read Device Identification
		0x01, // read device ID code: basic (vendor, product, revision)
		0x00, // object id: start at VendorName
	}
	b := make([]byte, 0, 7+len(pdu))
	b = binary.BigEndian.AppendUint16(b, 1)                  // transaction id
	b = binary.BigEndian.AppendUint16(b, 0)                  // protocol id: Modbus
	b = binary.BigEndian.AppendUint16(b, uint16(len(pdu)+1)) // length: unit + pdu
	b = append(b, 0xFF)                                      // unit id: 0xFF for TCP-native devices
	return append(b, pdu...)
}

// modbusExceptions are the standard exception codes. Decoding them is most of
// the value here: an exception proves the device is alive and speaking Modbus,
// and says where the fault is.
var modbusExceptions = map[byte]string{
	0x01: "illegal function — the device does not support Read Device Identification (common on simple slaves; not a fault)",
	0x02: "illegal data address",
	0x03: "illegal data value",
	0x04: "slave device failure — the device reports an internal fault",
	0x05: "acknowledge — request accepted, still processing",
	0x06: "slave device busy",
	0x08: "memory parity error",
	0x0A: "gateway path unavailable — the gateway has no route to the target device",
	0x0B: "gateway target device failed to respond — the gateway is up, the device behind it is not",
}

func decodeModbus(b []byte) (identity, fault string, ok bool) {
	if len(b) < 8 {
		return "", "", false
	}
	// A Modbus/TCP reply must echo protocol id 0 in the MBAP header.
	if binary.BigEndian.Uint16(b[2:4]) != 0 {
		return "", "", false
	}
	fn := b[7]
	if fn&0x80 != 0 { // exception response
		if len(b) < 9 {
			return "", "modbus exception (code truncated)", true
		}
		code := b[8]
		msg, known := modbusExceptions[code]
		if !known {
			msg = fmt.Sprintf("exception code 0x%02X", code)
		}
		return "", fmt.Sprintf("exception 0x%02X — %s", code, msg), true
	}
	if fn != 0x2B {
		return "", "", false
	}
	// The response PDU is seven bytes before the object list:
	//   0x2B, MEI type, read-device-id code, conformity level, more-follows,
	//   next-object-id, number-of-objects
	// then repeating [objectId][length][bytes]. Counting six of those instead of
	// seven made every identity read as an empty vendor string, because the
	// parser landed on the object-count byte and read the next byte as a length
	// of zero. Caught by docs/demo/fakeplc.py, not by reading.
	const pduHeader = 7
	if len(b) < 7+pduHeader+2 {
		return "speaks Modbus", "", true
	}
	rest := b[7+pduHeader:]
	names := []string{"vendor", "product", "revision"}
	var parts []string
	for i := 0; i < 3 && len(rest) >= 2; i++ {
		l := int(rest[1])
		if 2+l > len(rest) {
			break
		}
		parts = append(parts, names[i]+"="+sanitise(string(rest[2:2+l])))
		rest = rest[2+l:]
	}
	if len(parts) == 0 {
		return "speaks Modbus", "", true
	}
	return joinComma(parts), "", true
}

// ---- EtherNet/IP ----------------------------------------------------------

// enipListIdentity builds the ListIdentity command (0x63), which is the
// protocol's own discovery request: it exists to be sent to unknown devices and
// carries no session and no data.
func enipListIdentity() []byte {
	b := make([]byte, 24)
	binary.LittleEndian.PutUint16(b[0:2], 0x0063) // command: ListIdentity
	binary.LittleEndian.PutUint16(b[2:4], 0)      // length: no data
	return b
}

func decodeENIP(b []byte) (identity, fault string, ok bool) {
	if len(b) < 24 {
		return "", "", false
	}
	if binary.LittleEndian.Uint16(b[0:2]) != 0x0063 {
		return "", "", false
	}
	if status := binary.LittleEndian.Uint32(b[8:12]); status != 0 {
		return "", fmt.Sprintf("EtherNet/IP status 0x%08X", status), true
	}
	// The product name is a counted string near the end of the identity item.
	// Parsing it fully means walking CIP structures; narc takes the trailing
	// counted string when it is plausible and otherwise reports the protocol.
	if len(b) > 63 {
		nameLen := int(b[62])
		if nameLen > 0 && 63+nameLen <= len(b) {
			return sanitise(string(b[63 : 63+nameLen])), "", true
		}
	}
	return "speaks EtherNet/IP", "", true
}

// ---- OPC UA ---------------------------------------------------------------

// opcuaHello builds the OPC UA binary HELLO message: the transport handshake,
// which every server must answer with ACK before any session exists. No session
// is opened and nothing is read from the address space.
func opcuaHello() []byte {
	endpoint := []byte("opc.tcp://narc/")
	body := make([]byte, 0, 20+len(endpoint))
	body = binary.LittleEndian.AppendUint32(body, 0)     // protocol version
	body = binary.LittleEndian.AppendUint32(body, 65535) // receive buffer
	body = binary.LittleEndian.AppendUint32(body, 65535) // send buffer
	body = binary.LittleEndian.AppendUint32(body, 0)     // max message size
	body = binary.LittleEndian.AppendUint32(body, 0)     // max chunk count
	body = binary.LittleEndian.AppendUint32(body, uint32(len(endpoint)))
	body = append(body, endpoint...)

	msg := make([]byte, 0, 8+len(body))
	msg = append(msg, 'H', 'E', 'L', 'F')
	msg = binary.LittleEndian.AppendUint32(msg, uint32(8+len(body)))
	return append(msg, body...)
}

func decodeOPCUA(b []byte) (identity, fault string, ok bool) {
	if len(b) < 8 {
		return "", "", false
	}
	switch string(b[0:3]) {
	case "ACK":
		return "speaks OPC UA binary", "", true
	case "ERR":
		if len(b) >= 12 {
			code := binary.LittleEndian.Uint32(b[8:12])
			return "", fmt.Sprintf("OPC UA error 0x%08X (the server answered and refused the handshake)", code), true
		}
		return "", "OPC UA error", true
	}
	return "", "", false
}

// ---- shared ---------------------------------------------------------------

// sanitise strips control characters from device-supplied text. A PLC's vendor
// string is attacker-influenced data in the same way a service banner is, and
// narc already learned that lesson once — finding ㉑ was escape-sequence
// injection from a banner into narc's own output.
func sanitise(s string) string {
	out := make([]rune, 0, len(s))
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			continue
		}
		out = append(out, r)
		if len(out) >= 96 {
			break
		}
	}
	return string(out)
}

func joinComma(parts []string) string {
	out := ""
	for i, p := range parts {
		if i > 0 {
			out += ", "
		}
		out += p
	}
	return out
}
