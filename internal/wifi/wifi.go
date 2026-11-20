// Package wifi reads what the kernel knows about a Wi-Fi link: signal, the
// rates the radio negotiated, and how often it has to resend. Most people who
// try narc are on a Wi-Fi laptop, and for them "the network is slow" is very
// often "the signal is weak" — a fact the kernel has and nothing prints.
//
// It speaks nl80211 over generic netlink (the interface `iw` uses), which a
// normal user may read for their own station. No root, no `iw` binary.
package wifi

import (
	"errors"
	"time"
)

// Link is one interface's association with its access point.
type Link struct {
	Iface     string        `json:"iface"`
	BSSID     string        `json:"bssid,omitempty"`
	SSID      string        `json:"ssid,omitempty"`
	FreqMHz   int           `json:"freq_mhz,omitempty"`
	SignalDBm int           `json:"signal_dbm"`        // last frame
	AvgDBm    int           `json:"signal_avg_dbm"`    // the driver's running average, 0 if none
	TxMbps    float64       `json:"tx_mbps,omitempty"` // negotiated rate towards the AP
	RxMbps    float64       `json:"rx_mbps,omitempty"`
	TxPackets uint32        `json:"tx_packets"` // since association
	TxRetries uint32        `json:"tx_retries"` // frames that needed more than one try
	TxFailed  uint32        `json:"tx_failed"`  // frames that never got through
	Connected time.Duration `json:"connected_ns,omitempty"`
}

// ErrNotAssociated is returned for a wireless interface with no access point.
var ErrNotAssociated = errors.New("not associated with an access point")

// ErrUnsupported is returned where nl80211 does not exist.
var ErrUnsupported = errors.New("Wi-Fi link details need Linux nl80211")

// Signal is the best single number for the link: the average when the driver
// keeps one, which smooths out a single bad frame.
func (l Link) Signal() int {
	if l.AvgDBm != 0 {
		return l.AvgDBm
	}
	return l.SignalDBm
}

// Band names the frequency band, for a person reading it.
func (l Link) Band() string {
	switch {
	case l.FreqMHz >= 5925:
		return "6 GHz"
	case l.FreqMHz >= 4900:
		return "5 GHz"
	case l.FreqMHz >= 2400:
		return "2.4 GHz"
	}
	return ""
}

// Quality is the plain-words reading of the signal, on the scale every Wi-Fi
// vendor's guidance uses: -67 dBm is where voice and video stay reliable, -75
// where throughput falls away, and -80 is the edge of usable.
func Quality(dbm int) string {
	switch {
	case dbm == 0:
		return "unknown"
	case dbm >= -60:
		return "strong"
	case dbm >= -67:
		return "good"
	case dbm >= -75:
		return "fair"
	case dbm >= -80:
		return "weak"
	default:
		return "very weak"
	}
}
