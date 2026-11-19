package why

import (
	"net"
	"strings"
	"testing"
)

func mustNet(t *testing.T, cidr string) *net.IPNet {
	t.Helper()
	ip, n, err := net.ParseCIDR(cidr)
	if err != nil {
		t.Fatal(err)
	}
	n.IP = ip // as an interface reports it: its own address, with the mask
	return n
}

func TestOnLink(t *testing.T) {
	segs := []segment{
		{Iface: "wg0", Net: mustNet(t, "10.8.0.2/32")},
		{Iface: "wlan0", Net: mustNet(t, "192.168.1.10/24")},
	}
	cases := map[string]string{
		"192.168.1.200": "wlan0",
		"192.168.1.10":  "", // this host itself is not a neighbour
		"10.8.0.9":      "", // a /32 has no neighbours
		"8.8.8.8":       "",
		"not-an-ip":     "",
	}
	for ip, want := range cases {
		s, ok := onLink(ip, segs)
		if got := map[bool]string{true: s.Iface, false: ""}[ok]; got != want {
			t.Errorf("onLink(%s) = %q, want %q", ip, got, want)
		}
	}
}

// The bug this replaces: an unused LAN address was blamed on "the router"
// 192.168.1.10 — which was the machine narc was running on.
func TestOnLinkLayerNeverBlamesARouter(t *testing.T) {
	seg := segment{Iface: "wlan0", Net: mustNet(t, "192.168.1.10/24")}

	var nobody Layer
	onLinkLayer(&nobody, "192.168.1.200:443", "192.168.1.200", seg, "", false)
	for _, want := range []string{"answers for 192.168.1.200", "192.168.1.0/24", "no router"} {
		if !strings.Contains(nobody.Verdict, want) {
			t.Errorf("verdict %q lacks %q", nobody.Verdict, want)
		}
	}
	if strings.Contains(nobody.Verdict, "192.168.1.10") || strings.Contains(nobody.Verdict, "rejecting") {
		t.Errorf("verdict still blames this host: %q", nobody.Verdict)
	}
	if nobody.Finding == nil || nobody.Finding.Remedy == "" {
		t.Fatal("no finding or remedy")
	}

	var firewalled Layer
	onLinkLayer(&firewalled, "192.168.1.20:443", "192.168.1.20", seg, "00:00:5e:00:53:02", true)
	if !strings.Contains(firewalled.Verdict, "00:00:5e:00:53:02") || !strings.Contains(firewalled.Verdict, "firewall") {
		t.Errorf("an ARP answer should read as a device that drops traffic: %q", firewalled.Verdict)
	}
}
