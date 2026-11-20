//go:build linux

package wifi

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// Generic netlink, by hand. The messages are small and fixed — resolve the
// nl80211 family, then one GET_STATION dump and one GET_INTERFACE — so a
// dependency would be more code to trust than this is to read.
//
//	nlmsghdr  (16)  len u32 · type u16 · flags u16 · seq u32 · pid u32
//	genlmsghdr (4)  cmd u8 · version u8 · reserved u16
//	nlattr          len u16 · type u16 · payload, padded to 4

const (
	genlIDCtrl  = 0x10 // GENL_ID_CTRL, which x/sys does not export
	nlaTypeMask = 0x3fff
)

// Read returns the link on iface.
func Read(iface string) (Link, error) {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return Link{}, err
	}
	s, err := dial()
	if err != nil {
		return Link{}, err
	}
	defer s.close()

	fam, err := s.family("nl80211")
	if err != nil {
		return Link{}, fmt.Errorf("nl80211: %w", err)
	}
	l := Link{Iface: iface}

	idx := attrU32(unix.NL80211_ATTR_IFINDEX, uint32(ifi.Index))
	msgs, err := s.request(fam, unix.NL80211_CMD_GET_STATION, unix.NLM_F_DUMP, idx)
	if err != nil {
		return l, fmt.Errorf("station: %w", err)
	}
	found := false
	for _, m := range msgs {
		attrs := parseAttrs(m)
		if mac, ok := attrs[unix.NL80211_ATTR_MAC]; ok && len(mac) == 6 {
			l.BSSID = net.HardwareAddr(mac).String()
		}
		if info, ok := attrs[unix.NL80211_ATTR_STA_INFO]; ok {
			parseStaInfo(info, &l)
			found = true
			break // managed mode has exactly one station: the access point
		}
	}
	if !found {
		return l, ErrNotAssociated
	}

	if msgs, err := s.request(fam, unix.NL80211_CMD_GET_INTERFACE, 0, idx); err == nil && len(msgs) > 0 {
		attrs := parseAttrs(msgs[0])
		if ssid, ok := attrs[unix.NL80211_ATTR_SSID]; ok {
			l.SSID = string(ssid)
		}
		if f, ok := attrs[unix.NL80211_ATTR_WIPHY_FREQ]; ok && len(f) >= 4 {
			l.FreqMHz = int(binary.LittleEndian.Uint32(f))
		}
	}
	return l, nil
}

// Wireless lists the interfaces that are Wi-Fi radios.
func Wireless() []string {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []string
	for _, i := range ifs {
		if _, err := os.Stat("/sys/class/net/" + i.Name + "/phy80211"); err == nil {
			out = append(out, i.Name)
		}
	}
	return out
}

func parseStaInfo(b []byte, l *Link) {
	a := parseAttrs(b)
	if v, ok := a[unix.NL80211_STA_INFO_SIGNAL]; ok && len(v) >= 1 {
		l.SignalDBm = int(int8(v[0]))
	}
	if v, ok := a[unix.NL80211_STA_INFO_SIGNAL_AVG]; ok && len(v) >= 1 {
		l.AvgDBm = int(int8(v[0]))
	}
	if v, ok := a[unix.NL80211_STA_INFO_TX_BITRATE]; ok {
		l.TxMbps = rate(v)
	}
	if v, ok := a[unix.NL80211_STA_INFO_RX_BITRATE]; ok {
		l.RxMbps = rate(v)
	}
	l.TxPackets = u32(a[unix.NL80211_STA_INFO_TX_PACKETS])
	l.TxRetries = u32(a[unix.NL80211_STA_INFO_TX_RETRIES])
	l.TxFailed = u32(a[unix.NL80211_STA_INFO_TX_FAILED])
	if v := u32(a[unix.NL80211_STA_INFO_CONNECTED_TIME]); v > 0 {
		l.Connected = time.Duration(v) * time.Second
	}
}

// rate decodes a nested rate_info: BITRATE32 when present (100 kbit/s units,
// for rates above 6.5 Gbit/s), else the 16-bit BITRATE.
func rate(b []byte) float64 {
	a := parseAttrs(b)
	if v, ok := a[unix.NL80211_RATE_INFO_BITRATE32]; ok && len(v) >= 4 {
		return float64(binary.LittleEndian.Uint32(v)) / 10
	}
	if v, ok := a[unix.NL80211_RATE_INFO_BITRATE]; ok && len(v) >= 2 {
		return float64(binary.LittleEndian.Uint16(v)) / 10
	}
	return 0
}

func u32(v []byte) uint32 {
	if len(v) < 4 {
		return 0
	}
	return binary.LittleEndian.Uint32(v)
}

// parseAttrs reads a run of nlattrs. A later duplicate wins, which never
// happens in the messages read here.
func parseAttrs(b []byte) map[uint16][]byte {
	out := map[uint16][]byte{}
	for len(b) >= 4 {
		l := int(binary.LittleEndian.Uint16(b[0:2]))
		t := binary.LittleEndian.Uint16(b[2:4]) & nlaTypeMask
		if l < 4 || l > len(b) {
			break
		}
		out[t] = b[4:l]
		adv := (l + 3) &^ 3
		if adv > len(b) {
			break
		}
		b = b[adv:]
	}
	return out
}

func attr(typ uint16, payload []byte) []byte {
	l := 4 + len(payload)
	b := make([]byte, (l+3)&^3)
	binary.LittleEndian.PutUint16(b[0:2], uint16(l))
	binary.LittleEndian.PutUint16(b[2:4], typ)
	copy(b[4:], payload)
	return b
}

func attrU32(typ uint16, v uint32) []byte {
	p := make([]byte, 4)
	binary.LittleEndian.PutUint32(p, v)
	return attr(typ, p)
}

type sock struct {
	fd  int
	seq uint32
}

func dial() (*sock, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_GENERIC)
	if err != nil {
		return nil, fmt.Errorf("generic netlink socket: %w", err)
	}
	tv := unix.NsecToTimeval(int64(2 * time.Second))
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return &sock{fd: fd}, nil
}

func (s *sock) close() { unix.Close(s.fd) }

// family resolves a generic netlink family's id by name.
func (s *sock) family(name string) (uint16, error) {
	msgs, err := s.request(genlIDCtrl, unix.CTRL_CMD_GETFAMILY, 0,
		attr(unix.CTRL_ATTR_FAMILY_NAME, append([]byte(name), 0)))
	if err != nil {
		return 0, err
	}
	for _, m := range msgs {
		if v, ok := parseAttrs(m)[unix.CTRL_ATTR_FAMILY_ID]; ok && len(v) >= 2 {
			return binary.LittleEndian.Uint16(v), nil
		}
	}
	return 0, errors.New("family not found (no Wi-Fi driver loaded?)")
}

// request sends one generic netlink command and returns each reply's
// attributes (the bytes after the genl header), reading until DONE for a dump.
func (s *sock) request(typ uint16, cmd uint8, flags uint16, attrs ...[]byte) ([][]byte, error) {
	s.seq++
	body := []byte{cmd, 1, 0, 0}
	for _, a := range attrs {
		body = append(body, a...)
	}
	msg := make([]byte, unix.NLMSG_HDRLEN, unix.NLMSG_HDRLEN+len(body))
	binary.LittleEndian.PutUint32(msg[0:4], uint32(unix.NLMSG_HDRLEN+len(body)))
	binary.LittleEndian.PutUint16(msg[4:6], typ)
	binary.LittleEndian.PutUint16(msg[6:8], unix.NLM_F_REQUEST|unix.NLM_F_ACK|flags)
	binary.LittleEndian.PutUint32(msg[8:12], s.seq)
	msg = append(msg, body...)
	if err := unix.Sendto(s.fd, msg, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}

	var out [][]byte
	buf := make([]byte, 1<<16)
	for {
		n, _, err := unix.Recvfrom(s.fd, buf, 0)
		if err != nil {
			return out, err
		}
		b := buf[:n]
		for len(b) >= unix.NLMSG_HDRLEN {
			l := int(binary.LittleEndian.Uint32(b[0:4]))
			t := binary.LittleEndian.Uint16(b[4:6])
			seq := binary.LittleEndian.Uint32(b[8:12])
			if l < unix.NLMSG_HDRLEN || l > len(b) {
				return out, errors.New("truncated netlink message")
			}
			m := b[unix.NLMSG_HDRLEN:l]
			b = b[(l+3)&^3:]
			if seq != s.seq {
				continue
			}
			switch t {
			case unix.NLMSG_DONE:
				return out, nil
			case unix.NLMSG_ERROR:
				if len(m) >= 4 {
					if code := int32(binary.LittleEndian.Uint32(m[0:4])); code != 0 {
						return out, unix.Errno(-code)
					}
				}
				return out, nil // the ACK: a non-dump request is complete
			default:
				if len(m) >= 4 {
					// Copied: buf is reused by the next read, and a reply kept
					// as a slice of it became the ACK's bytes.
					out = append(out, append([]byte(nil), m[4:]...)) // skip the genl header
				}
			}
		}
	}
}
