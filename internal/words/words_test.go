package words

import "testing"

func TestCount(t *testing.T) {
	for _, tc := range []struct {
		got, want string
	}{
		{Count(0, "host"), "0 hosts"},
		{Count(1, "host"), "1 host"},
		{Count(2, "host"), "2 hosts"},
		{Count(1, "address", "addresses"), "1 address"},
		{Count(3, "address", "addresses"), "3 addresses"},
		{Noun(2, "process", "processes"), "processes"},
	} {
		if tc.got != tc.want {
			t.Errorf("got %q, want %q", tc.got, tc.want)
		}
	}
}
