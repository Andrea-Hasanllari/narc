//go:build !linux

package doctor

import "runtime"

// defaultRoute has no implementation outside Linux yet. Callers degrade to
// skipping the gateway check and say so, rather than reporting a healthy route
// they never looked at.
func defaultRoute() (iface, gateway string, ok bool) { return "", "", false }

// defaultRoutes4 likewise: no table, so no equal-metric finding.
func defaultRoutes4() []defRoute { return nil }

func defaultRoutes6() []defRoute { return nil }

// OnLinkRoutes likewise: no table, so the conflict check treats every
// off-subnet neighbour as off-subnet, as it did before it knew about routes.
func OnLinkRoutes(string) []string { return nil }

// RouteSupport reports whether this build can find the default route, and how.
func RouteSupport() (bool, string) {
	return false, "no routing-table reader for " + runtime.GOOS +
		" (Linux reads /proc/net/route — see PORTING.md)"
}

// sysNet is a Linux path; without it nothing is said about an interface.
var sysNet = ""
