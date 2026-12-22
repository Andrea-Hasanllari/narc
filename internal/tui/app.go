package tui

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/conns"
	"github.com/Andrea-Hasanllari/narc/internal/doctor"
	"github.com/Andrea-Hasanllari/narc/internal/scan"
	"github.com/Andrea-Hasanllari/narc/internal/words"
	tea "github.com/charmbracelet/bubbletea"
)

// App is bare `narc` on a terminal: one program over the engines the
// subcommands already have (F33).
//
// The panels used to be three separate programs that could not reach each
// other. Here they are tabs, the home tab is a doctor that keeps re-checking,
// and any row that names a host or a connection can be asked `why` without
// leaving the screen.
type App struct {
	tabs   []string
	active int

	doctor *DoctorModel
	hosts  *Model // nil until the Hosts tab is first opened: a sweep sends packets
	conns  *ConnsModel
	path   *PathModel
	db     *DBTab
	why    *WhyModel // overlay, or nil

	scanOpts scan.Options
	hostsErr error
	dsn      string // $NARC_DSN, so `y` can include the database's own health

	// help is the console's own key list, for the tabs that have none
	// (Doctor and Path); Hosts and Conns answer ? themselves.
	help bool

	width, height int
}

const (
	tabDoctor = iota
	tabHosts
	tabConns
	tabPath
	tabDB
)

// chrome is the rows the app draws above a tab: the title bar, the tab strip,
// and a blank line.
const chrome = 3

func NewApp(doctorOpts doctor.Options, interval time.Duration, coll conns.Collector, scanOpts scan.Options) *App {
	return &App{
		tabs:     []string{"Doctor", "Hosts", "Conns", "Path", "DB"},
		db:       NewDBTab(doctorOpts.DSN),
		dsn:      doctorOpts.DSN,
		path:     NewPathModel(),
		doctor:   NewDoctorModel(doctorOpts, interval, scanOpts),
		conns:    NewConnsModel(coll, 2*time.Second, 5*time.Second),
		scanOpts: scanOpts,
	}
}

func (a *App) Init() tea.Cmd {
	return tea.Batch(a.doctor.Init(), a.conns.Init(), appClock())
}

type appClockMsg time.Time

func appClock() tea.Cmd {
	return tea.Tick(time.Second, func(t time.Time) tea.Msg { return appClockMsg(t) })
}

// childSize is the window a tab gets: everything below the app's chrome.
func (a *App) childSize() tea.WindowSizeMsg {
	h := a.height - chrome
	if h < 1 {
		h = 1
	}
	return tea.WindowSizeMsg{Width: a.width, Height: h}
}

func (a *App) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		a.width, a.height = msg.Width, msg.Height
		return a, a.broadcast(a.childSize())
	case appClockMsg:
		return a, appClock()
	case tea.KeyMsg:
		return a.key(msg)
	}
	// Everything else is some panel's own message: a sweep result, a socket
	// report, a doctor run. Each panel ignores the types it does not own, so
	// every message can go to every panel.
	return a, a.broadcast(msg)
}

func (a *App) broadcast(msg tea.Msg) tea.Cmd {
	var cmds []tea.Cmd
	_, c := a.doctor.Update(msg)
	cmds = append(cmds, c)
	_, c = a.conns.Update(msg)
	cmds = append(cmds, c)
	_, c = a.path.Update(msg)
	cmds = append(cmds, c)
	_, c = a.db.Update(msg)
	cmds = append(cmds, c)
	if a.hosts != nil {
		_, c = a.hosts.Update(msg)
		cmds = append(cmds, c)
	}
	if a.why != nil {
		_, c = a.why.Update(msg)
		cmds = append(cmds, c)
	}
	return tea.Batch(cmds...)
}

// capturing is true while the active panel takes typed text: then '1' and 'q'
// are characters in a filter, not commands.
func (a *App) capturing() bool {
	switch a.active {
	case tabHosts:
		return a.hosts != nil && a.hosts.Capturing()
	case tabConns:
		return a.conns.Capturing()
	case tabPath:
		return a.path.Capturing()
	}
	return false
}

func (a *App) key(k tea.KeyMsg) (tea.Model, tea.Cmd) {
	key := k.String()
	if key == "ctrl+c" {
		return a.quit()
	}

	if a.why != nil {
		switch key {
		case "esc", "q", "backspace", "y":
			a.why.Close()
			a.why = nil
		case "r":
			if a.why.report != nil {
				return a, a.openWhy(a.why.host, a.why.port)
			}
		}
		return a, nil
	}

	if a.help {
		a.help = false
		if key == "q" {
			return a.quit()
		}
		return a, nil
	}

	if !a.capturing() {
		switch key {
		case "?":
			if a.active == tabDoctor || a.active == tabPath || a.active == tabDB {
				a.help = true
				return a, nil
			}
		case "q":
			return a.quit()
		case "1", "2", "3", "4", "5":
			return a, a.switchTo(int(key[0] - '1'))
		case "tab":
			return a, a.switchTo((a.active + 1) % len(a.tabs))
		case "shift+tab":
			return a, a.switchTo((a.active + len(a.tabs) - 1) % len(a.tabs))
		case "y":
			if host, port, ok := a.selectedTarget(); ok {
				return a, a.openWhy(host, port)
			}
			return a, nil
		case "h":
			if a.active == tabHosts || a.active == tabConns || a.active == tabDB {
				if host, _, ok := a.selectedTarget(); ok {
					a.switchTo(tabPath)
					return a, a.path.Start(host)
				}
				return a, nil
			}
		}
	}

	var cmd tea.Cmd
	switch a.active {
	case tabDoctor:
		_, cmd = a.doctor.Update(k)
	case tabHosts:
		if a.hosts != nil {
			_, cmd = a.hosts.Update(k)
		}
	case tabConns:
		_, cmd = a.conns.Update(k)
	case tabPath:
		_, cmd = a.path.Update(k)
	case tabDB:
		_, cmd = a.db.Update(k)
	}
	return a, dropQuit(cmd)
}

// dropQuit stops a panel's own "q quits" from ending the whole app. The app
// owns q; a panel only ever returns tea.Quit for it, and only as the whole
// command, so comparing the function is enough.
func dropQuit(cmd tea.Cmd) tea.Cmd {
	if cmd == nil {
		return nil
	}
	if fmt.Sprintf("%p", cmd) == fmt.Sprintf("%p", tea.Cmd(tea.Quit)) {
		return nil
	}
	return cmd
}

func (a *App) switchTo(i int) tea.Cmd {
	if i < 0 || i >= len(a.tabs) {
		return nil
	}
	a.active = i
	a.db.Hide()
	switch {
	case i == tabHosts && a.hosts == nil:
		return a.openHosts()
	case i == tabDB:
		return a.db.Show()
	}
	return nil
}

// openHosts starts the sweep the first time the tab is opened, on the subnet
// doctor located. It is never started at launch: a sweep sends a packet to
// every address on the segment, which is not something to do unasked.
func (a *App) openHosts() tea.Cmd {
	r := a.doctor.Report()
	if r == nil || r.Subnet == "" {
		a.hostsErr = fmt.Errorf("no subnet located yet — doctor is still running, or this host has no default route")
		return nil
	}
	m, err := NewModel(r.Subnet, a.scanOpts)
	if err != nil {
		a.hostsErr = err
		return nil
	}
	a.hosts, a.hostsErr = m, nil
	_, c := m.Update(a.childSize())
	return tea.Batch(m.Init(), c)
}

func (a *App) selectedTarget() (string, int, bool) {
	switch a.active {
	case tabHosts:
		if a.hosts != nil {
			return a.hosts.SelectedTarget()
		}
	case tabConns:
		return a.conns.SelectedTarget()
	case tabDB:
		return a.db.Target()
	}
	return "", 0, false
}

func (a *App) openWhy(host string, port int) tea.Cmd {
	if a.why != nil {
		a.why.Close()
	}
	a.why = NewWhyModel(host, port, a.dsn)
	a.why.host, a.why.port = host, port
	_, c := a.why.Update(a.childSize())
	return tea.Batch(a.why.Init(), c)
}

func (a *App) quit() (tea.Model, tea.Cmd) {
	a.doctor.Close()
	a.path.Close()
	a.db.Close()
	if a.why != nil {
		a.why.Close()
	}
	if a.hosts != nil {
		a.hosts.Close()
	}
	return a, tea.Quit
}

func (a *App) View() string {
	var b strings.Builder
	b.WriteString(highlight(a.titleBar(), a.width) + "\n")
	b.WriteString(a.tabStrip() + "\n\n")
	switch {
	case a.why != nil:
		b.WriteString(a.why.View())
	case a.help:
		b.WriteString(a.helpView())
	case a.active == tabDoctor:
		a.doctor.SetSockets(a.conns.report)
		b.WriteString(a.doctor.View())
	case a.active == tabHosts:
		if a.hosts == nil {
			msg := "  opening…"
			if a.hostsErr != nil {
				msg = "  " + a.hostsErr.Error() + " — press 2 to try again"
			}
			b.WriteString(cDim.Render(msg))
		} else {
			b.WriteString(a.hosts.View())
		}
	case a.active == tabConns:
		b.WriteString(a.conns.View())
	case a.active == tabPath:
		b.WriteString(a.path.View())
	case a.active == tabDB:
		b.WriteString(a.db.View())
	}
	return clampFrame(b.String(), a.width, a.height)
}

// titleBar names the machine and the network, and carries the overall state
// so it is visible from every tab.
func (a *App) titleBar() string {
	host, _ := os.Hostname()
	left := cTitle.Render("narc") + cDim.Render(" · ") + cCyan.Render(host)
	state := cDim.Render("checking…")
	if r := a.doctor.Report(); r != nil {
		if r.Iface != "" {
			left += cDim.Render(" · " + r.Subnet + " via " + r.Iface)
		}
		crit, warn := 0, 0
		for _, f := range r.Findings {
			switch f.Severity {
			case doctor.Critical:
				crit++
			case doctor.Warning:
				warn++
			}
		}
		switch {
		case crit > 0:
			state = cRed.Render(fmt.Sprintf("✗ %d critical", crit))
		case warn > 0:
			state = cYellow.Render("⚠ " + words.Count(warn, "warning"))
		default:
			state = cGreen.Render("✓ healthy")
			if len(r.Skipped) > 0 {
				state = cYellow.Render("✓ nothing wrong found")
			}
		}
		if n := len(r.Skipped); n > 0 {
			state += cYellow.Render(fmt.Sprintf(" · %d not checked", n))
		}
	}
	right := state + cDim.Render("  "+time.Now().Format("15:04:05"))
	return spread(left, right, a.width)
}

func (a *App) tabStrip() string {
	var parts []string
	for i, name := range a.tabs {
		label := fmt.Sprintf(" %d %s ", i+1, name)
		if i == a.active && a.why == nil {
			parts = append(parts, cTab.Render(label))
		} else {
			parts = append(parts, cDim.Render(label))
		}
	}
	hint := "y why   h hops   tab switch   ? keys   q quit"
	if a.active == tabDoctor || a.active == tabPath || (a.active == tabDB && a.dsn == "") || (a.active == tabConns && a.conns.byApp) {
		hint = "tab switch   ? keys   q quit"
	}
	if a.why != nil {
		hint = "esc back"
	}
	if a.help {
		hint = "any key back"
	}
	return spread(strings.Join(parts, " "), cDim.Render(hint), a.width)
}

// spread puts left and right on one line, right-aligned, dropping the right
// side when the line is too narrow for both.
func spread(left, right string, w int) string {
	gap := w - textWidth(left) - textWidth(right) - 1
	if w <= 0 || gap < 1 {
		return left
	}
	return left + strings.Repeat(" ", gap) + right
}

// helpView lists every key the console answers, the ones it owns on every tab
// first. The Doctor and Path tabs had no ? of their own, so 1–4, y and h were
// written down nowhere inside the program.
func (a *App) helpView() string {
	type row struct{ k, what string }
	section := func(b *strings.Builder, title string, rows []row) {
		b.WriteString(cDim.Render(title) + "\n")
		for _, r := range rows {
			b.WriteString("  " + cCyan.Render(pad(r.k, 16)) + r.what + "\n")
		}
		b.WriteString("\n")
	}
	var b strings.Builder
	b.WriteString(cTitle.Render("narc") + cDim.Render(" · console · keys") + "\n\n")
	section(&b, "everywhere", []row{
		{"1 2 3 4 5", "Doctor, Hosts, Conns, Path, DB"},
		{"tab shift+tab", "next / previous tab"},
		{"y", "why: walk every layer to the selected host or connection, or the database (Hosts, Conns, DB)"},
		{"h", "hops: open it in the Path tab (Hosts, Conns, DB)"},
		{"?", "keys — Hosts and Conns have their own list"},
		{"q ctrl+c", "quit"},
	})
	section(&b, "Doctor", []row{
		{"r", "re-run the checks now, with a new login if the database refused the last"},
	})
	section(&b, "Path", []row{
		{"e /", "change the destination"},
		{"m", "measure the path MTU again"},
	})
	section(&b, "DB", []row{
		{"a", "every session, or only the flagged ones"},
		{"p", "pause — it also stops reading while another tab is open"},
		{"r", "read now, or connect again after a failure"},
	})
	b.WriteString(cDim.Render("narc only reports: every fix is printed for you to run, never run for you") + "\n\n")
	b.WriteString(cDim.Render("any key to go back"))
	return b.String()
}
