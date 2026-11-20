//go:build linux

package wifi

import (
	"encoding/binary"
	"testing"

	"golang.org/x/sys/unix"
)

func u16b(v uint16) []byte { b := make([]byte, 2); binary.LittleEndian.PutUint16(b, v); return b }
func u32b(v uint32) []byte { b := make([]byte, 4); binary.LittleEndian.PutUint32(b, v); return b }

// A station-info nest as nl80211 sends it: signal as a signed byte, rates as a
// nested rate_info (with the NLA_F_NESTED bit set on the type, which must be
// masked), counters as u32.
func TestParseStaInfo(t *testing.T) {
	const nested = 0x8000
	tx := append(attr(unix.NL80211_RATE_INFO_BITRATE, u16b(3900)), attr(unix.NL80211_RATE_INFO_BITRATE32, u32b(3900))...)
	rx := attr(unix.NL80211_RATE_INFO_BITRATE, u16b(65)) // 6.5 Mbit/s, 16-bit only
	var info []byte
	info = append(info, attr(unix.NL80211_STA_INFO_SIGNAL, []byte{0xbc})...)     // -68
	info = append(info, attr(unix.NL80211_STA_INFO_SIGNAL_AVG, []byte{0xbe})...) // -66
	info = append(info, attr(unix.NL80211_STA_INFO_TX_BITRATE|nested, tx)...)
	info = append(info, attr(unix.NL80211_STA_INFO_RX_BITRATE|nested, rx)...)
	info = append(info, attr(unix.NL80211_STA_INFO_TX_PACKETS, u32b(30643))...)
	info = append(info, attr(unix.NL80211_STA_INFO_TX_RETRIES, u32b(8384))...)
	info = append(info, attr(unix.NL80211_STA_INFO_CONNECTED_TIME, u32b(2170))...)

	var l Link
	parseStaInfo(info, &l)
	if l.SignalDBm != -68 || l.AvgDBm != -66 || l.Signal() != -66 {
		t.Errorf("signal %d avg %d", l.SignalDBm, l.AvgDBm)
	}
	if l.TxMbps != 390 || l.RxMbps != 6.5 {
		t.Errorf("rates tx %v rx %v", l.TxMbps, l.RxMbps)
	}
	if l.TxPackets != 30643 || l.TxRetries != 8384 || l.Connected.Minutes() < 36 {
		t.Errorf("counters %+v", l)
	}
}

// A malformed length must stop the walk, not read past the message.
func TestParseAttrsTruncated(t *testing.T) {
	b := attr(1, u32b(7))
	b = append(b, 0xff, 0x00, 0x02, 0x00) // claims 255 bytes
	a := parseAttrs(b)
	if len(a) != 1 || u32(a[1]) != 7 {
		t.Errorf("got %v", a)
	}
}
