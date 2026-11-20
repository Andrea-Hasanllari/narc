package oui

import "testing"

func TestVendor(t *testing.T) {
	tests := map[string]string{
		"b8:27:eb:12:34:56": "Raspberry Pi Foundation",
		"E8-0A-B9-00-00-01": "Cisco Systems", // dashes and capitals, as Windows prints them
		"3c:22:fb:aa:bb:cc": "Apple",
		"00:15:5d:00:00:01": "Microsoft", // Hyper-V
		"52:54:00:12:34:56": "QEMU/KVM virtual NIC",
		"02:42:ac:11:00:02": "Docker virtual NIC",
		"da:a1:19:00:00:01": Randomized, // a phone's private address
		"00:00:00:00:00:00": "",
		"not a mac":         "",
	}
	for mac, want := range tests {
		if got := Vendor(mac); got != want {
			t.Errorf("Vendor(%q) = %q, want %q", mac, got, want)
		}
	}
	if n := Len(); n < 30000 {
		t.Errorf("only %d prefixes embedded — regenerate with go generate ./internal/oui", n)
	}
}

func BenchmarkVendor(b *testing.B) {
	Vendor("b8:27:eb:12:34:56")
	for i := 0; i < b.N; i++ {
		Vendor("b8:27:eb:12:34:56")
	}
}
