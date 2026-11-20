//go:build !linux

package doctor

import "runtime"

// defaultRoute has no implementation outside Linux yet. Callers degrade to
// skipping the gateway check and say so, rather than reporting a healthy route
// they never looked at.
func defaultRoute() (iface, gateway string, ok bool) { return "", "", false }

// defaultRoutes4 likewise: no table, so no equal-metric finding.
func defaultRoutes4() []defRoute { return nil }

// RouteSupport reports whether this build can find the default route, and how.
func RouteSupport() (bool, string) {
	return false, "no routing-table reader for " + runtime.GOOS +
		" (Linux reads /proc/net/route — see PORTING.md)"
}
