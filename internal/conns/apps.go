package conns

import "sort"

// App is the sockets of one program, however many processes it runs as.
// Browsers, Electron apps and Spotify each spread their connections over
// several pids; a table keyed by pid showed one app as two unrelated rows.
type App struct {
	Name    string         `json:"name"` // "" for sockets no process owns
	PIDs    []int          `json:"pids,omitempty"`
	Unit    string         `json:"unit,omitempty"` // when every pid shares one
	Total   int            `json:"total"`
	Flagged int            `json:"flagged"`
	States  map[string]int `json:"states"`
	Peers   map[string]int `json:"peers"`
}

// ByApp groups sockets by process name. Order: apps with a flagged socket
// first, then the busiest, and the unowned sockets last — TIME_WAIT outlives
// its process, and there is nothing to do about those.
func ByApp(socks []Socket) []App {
	idx := map[string]int{}
	var out []App
	pids := map[string]map[int]bool{}
	for _, s := range socks {
		name := s.Process
		if s.PID == 0 {
			name = ""
		}
		i, ok := idx[name]
		if !ok {
			i = len(out)
			idx[name] = i
			out = append(out, App{Name: name, Unit: s.Unit, States: map[string]int{}, Peers: map[string]int{}})
			pids[name] = map[int]bool{}
		}
		a := &out[i]
		a.Total++
		a.States[s.State]++
		if len(s.Flags) > 0 {
			a.Flagged++
		}
		if s.RemoteAddr != "" {
			a.Peers[s.RemoteAddr]++
		}
		if a.Unit != s.Unit {
			a.Unit = ""
		}
		if s.PID != 0 && !pids[name][s.PID] {
			pids[name][s.PID] = true
			a.PIDs = append(a.PIDs, s.PID)
		}
	}
	for i := range out {
		sort.Ints(out[i].PIDs)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if (a.Flagged > 0) != (b.Flagged > 0) {
			return a.Flagged > 0
		}
		if (a.Name == "") != (b.Name == "") {
			return b.Name == ""
		}
		if a.Total != b.Total {
			return a.Total > b.Total
		}
		return a.Name < b.Name
	})
	return out
}
