package wifi

import "testing"

func TestQualityAndBand(t *testing.T) {
	for dbm, want := range map[int]string{-55: "strong", -66: "good", -70: "fair", -78: "weak", -85: "very weak", 0: "unknown"} {
		if got := Quality(dbm); got != want {
			t.Errorf("Quality(%d) = %q, want %q", dbm, got, want)
		}
	}
	for f, want := range map[int]string{2437: "2.4 GHz", 5180: "5 GHz", 6115: "6 GHz", 0: ""} {
		if got := (Link{FreqMHz: f}).Band(); got != want {
			t.Errorf("Band(%d) = %q, want %q", f, got, want)
		}
	}
}
