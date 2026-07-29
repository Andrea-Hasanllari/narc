package hostdetail

import (
	"context"
	"fmt"
	"os/exec"
	"time"
)

// FingerprintOS runs nmap's OS detection (-O) against a host. It's kept out of
// the default Probe because it's slow (several seconds), needs raw sockets
// (root), and — unlike -sV on already-known-open ports — isn't something
// you'd want to pay for on every drill-down.
func FingerprintOS(ctx context.Context, ip string) ([]OSMatch, error) {
	if _, err := exec.LookPath("nmap"); err != nil {
		return nil, fmt.Errorf("nmap not found in PATH")
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, "nmap", "-O", "-Pn", "-T4", "-oX", "-", ip)
	out, err := cmd.Output()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok && len(ee.Stderr) > 0 {
			return nil, fmt.Errorf("nmap: %s", firstLine(ee.Stderr))
		}
		return nil, err
	}
	matches, err := parseNmapOS(out)
	if err != nil {
		return nil, err
	}
	if len(matches) == 0 {
		return nil, fmt.Errorf("no OS matches found (needs open+closed ports to fingerprint reliably)")
	}
	return matches, nil
}
