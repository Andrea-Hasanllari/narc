//go:build linux

package nic

import (
	"context"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"time"
)

// defaultRoot is sysfs's network directory. Everything this package reads is a
// small text file under here — no packets are sent, nothing is opened, and no
// privilege is required.
const defaultRoot = "/sys/class/net"

// ARPHRD types from linux/if_arp.h. Loopback is skipped by default because it
// has no physical layer to have a fault in.
const (
	arphrdEther    = 1
	arphrdLoopback = 772
)

// IFF_UP from linux/if.h: the administrative "this interface should work" bit,
// as distinct from carrier, which is the wire's opinion.
const iffUp = 0x1

// Support reports whether this build can read interface counters, and how.
func Support() (bool, string) {
	if _, err := os.Stat(defaultRoot); err != nil {
		return false, "no " + defaultRoot + " on this system"
	}
	return true, defaultRoot + " link state + driver statistics (unprivileged)"
}

// Collect takes one sample of every interface.
//
// Everything is read through an fs.FS. Locally that is os.DirFS over
// /sys/class/net; for a host collected over SSH it is a map of files that
// arrived a moment ago. The judgement, the counters and the remedies are then
// identical either way — a remote posture is not a second implementation of
// this, it is the same one pointed at different bytes.
func Collect(o Options) (Sample, error) {
	fsys := o.FS
	if fsys == nil {
		root := o.Root
		if root == "" {
			root = defaultRoot
		}
		fsys = os.DirFS(root)
	}
	ents, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return Sample{}, err
	}

	s := Sample{At: time.Now()}
	for _, e := range ents {
		name := e.Name()
		dir := name

		typ, ok := readUint(fsys, dir+"/type")
		if !ok {
			continue // not an interface directory
		}
		if !o.All && typ == arphrdLoopback {
			continue
		}

		l := Link{Name: name, OperState: readString(fsys, dir+"/operstate")}
		l.MAC = readString(fsys, dir+"/address")
		if v, ok := readUint(fsys, dir+"/mtu"); ok {
			l.MTU = int(v)
		}
		if v, ok := readHex(fsys, dir+"/flags"); ok {
			l.Flags = v
			l.AdminUp = v&iffUp != 0
		}
		// carrier is unreadable (EINVAL) on an interface that is administratively
		// down — the kernel refuses rather than answering 0 — so a failed read
		// means "no link", not an error worth reporting.
		if v, ok := readUint(fsys, dir+"/carrier"); ok {
			l.Carrier = v == 1
		}
		if v, ok := readUint(fsys, dir+"/carrier_changes"); ok {
			l.CarrierChanges = v
		}

		// speed and duplex are the two reads that fail routinely and must never
		// be mistaken for findings: a down Ethernet port answers speed "-1" and
		// duplex "unknown", and a wireless interface refuses both outright.
		if v, err := readInt(fsys, dir+"/speed"); err == nil && v >= 0 {
			l.Speed, l.SpeedKnown = int(v), true
		}
		if d := readString(fsys, dir+"/duplex"); d != "" && d != "unknown" {
			l.Duplex, l.DuplexKnown = d, true
		}
		// The wireless directory is the reliable tell; type is ARPHRD_ETHER for
		// wifi too, so it cannot be used to distinguish them.
		if _, err := fs.Stat(fsys, dir+"/wireless"); err == nil {
			l.Wireless = true
		}
		// Hardware, USB and virtio included, links to its device here.
		if _, err := fs.Stat(fsys, dir+"/device"); err != nil {
			l.virtual = true
		}
		if typ != arphrdEther && typ != arphrdLoopback && !o.All {
			// Tunnels, bridges and the like have counters but no physical layer;
			// judging them for CRC errors is meaningless.
			continue
		}

		l.Stats = readCounters(fsys, dir+"/statistics")
		s.Links = append(s.Links, l)
	}
	return s, nil
}

// Run takes the two samples the judgement needs and analyses them. With a zero
// interval it takes one, and the report carries no deltas — every rate-based
// finding is silently unavailable, which is why the default is not zero.
func Run(ctx context.Context, o Options) (*Report, error) {
	if o.Root == "" {
		o.Root = defaultRoot
	}
	host, _ := os.Hostname()

	first, err := Collect(o)
	if err != nil {
		return nil, err
	}

	r := &Report{Host: host, CollectedAt: first.At, Links: first.Links}

	if o.Interval > 0 {
		select {
		case <-ctx.Done():
			// Interrupted before the second sample: report what the single
			// sample supports rather than nothing, and say so.
			r.Skipped = append(r.Skipped,
				"interrupted before the second sample — rate-based checks (wire errors, drops, flap) did not run")
			r.Analyze(o)
			return r, nil
		case <-time.After(o.Interval):
		}

		second, err := Collect(o)
		if err != nil {
			return nil, err
		}
		r.Links = second.Links
		r.Interval = second.At.Sub(first.At)
		r.Deltas = Diff(first, second)
	} else {
		r.Skipped = append(r.Skipped,
			"--interval 0: lifetime totals only, so a counter that stopped moving long ago cannot be told from one moving now")
	}

	r.Analyze(o)
	return r, nil
}

func readString(fsys fs.FS, path string) string {
	b, err := fs.ReadFile(fsys, path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func readUint(fsys fs.FS, path string) (uint64, bool) {
	s := readString(fsys, path)
	if s == "" {
		return 0, false
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// readInt is separate because speed is the one field that is legitimately
// negative: -1 is how the kernel says "I don't know".
func readInt(fsys fs.FS, path string) (int64, error) {
	s := readString(fsys, path)
	if s == "" {
		return 0, os.ErrNotExist
	}
	return strconv.ParseInt(s, 10, 64)
}

func readHex(fsys fs.FS, path string) (uint64, bool) {
	s := strings.TrimPrefix(readString(fsys, path), "0x")
	if s == "" {
		return 0, false
	}
	v, err := strconv.ParseUint(s, 16, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// readCounters reads the statistics directory. A missing counter reads as zero:
// drivers genuinely differ in which they export, and an absent counter means
// "this driver doesn't report it", not "the value is interesting".
func readCounters(fsys fs.FS, dir string) Counters {
	g := func(name string) uint64 { v, _ := readUint(fsys, dir+"/"+name); return v }
	return Counters{
		RxPackets: g("rx_packets"), TxPackets: g("tx_packets"),
		RxBytes: g("rx_bytes"), TxBytes: g("tx_bytes"),
		RxCRCErrors: g("rx_crc_errors"), RxFrameErrors: g("rx_frame_errors"),
		RxLengthErrors: g("rx_length_errors"),
		RxDropped:      g("rx_dropped"), RxFIFO: g("rx_fifo_errors"),
		RxMissed: g("rx_missed_errors"), RxOver: g("rx_over_errors"),
		RxNoHand:  g("rx_nohandler"),
		TxDropped: g("tx_dropped"), TxFIFO: g("tx_fifo_errors"),
		TxCarrier: g("tx_carrier_errors"), TxAborted: g("tx_aborted_errors"),
		TxHeartbeat: g("tx_heartbeat_errors"), TxWindow: g("tx_window_errors"),
		Collisions: g("collisions"),
		RxErrors:   g("rx_errors"), TxErrors: g("tx_errors"),
	}
}
