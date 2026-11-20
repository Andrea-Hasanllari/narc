package cmd

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Andrea-Hasanllari/narc/internal/why"
	"github.com/charmbracelet/x/ansi"
)

// whyLive draws the walk as it happens: one row per layer, a spinner on the
// layer in flight, each row settling to ✓/✗ the moment it is decided (F22).
//
// It used to print nothing until every layer was done — up to ten seconds of
// blank terminal against a slow target, which reads as narc having hung. The
// walk is sequential by design (each layer depends on the one before), so
// watching it advance is also the clearest way to see *where* it stopped.
//
// It only ever draws while the walk runs. When the walk ends, the live block is
// erased and the ordinary report printed in its place, so the final output —
// what gets copied into a ticket — is byte-for-byte what a non-live run prints.
type whyLive struct {
	mu     sync.Mutex
	p      why.Progress
	frame  int
	drawn  int // lines on screen from the last draw
	width  int
	done   chan struct{}
	exited chan struct{}
}

var spinner = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

// liveOrder is every row the walk can produce, in the order it draws them.
var liveOrder = []string{why.LayerDNS, why.LayerL3, why.LayerL4, why.LayerTLS, why.LayerApp, why.LayerDep, why.LayerSelf}

func newWhyLive(target string) *whyLive {
	lv := &whyLive{
		p:      why.Progress{Target: target, Active: why.LayerDNS},
		width:  termWidth(),
		done:   make(chan struct{}),
		exited: make(chan struct{}),
	}
	go lv.loop()
	return lv
}

// update is the walk's Progress callback.
func (lv *whyLive) update(p why.Progress) {
	lv.mu.Lock()
	lv.p = p
	lv.mu.Unlock()
}

func (lv *whyLive) loop() {
	defer close(lv.exited)
	t := time.NewTicker(80 * time.Millisecond)
	defer t.Stop()
	start := time.Now()
	for {
		lv.draw(time.Since(start))
		select {
		case <-lv.done:
			lv.erase()
			return
		case <-t.C:
		}
	}
}

// stop ends the animation and leaves the screen as it was before it started.
func (lv *whyLive) stop() {
	close(lv.done)
	<-lv.exited
}

func (lv *whyLive) erase() {
	if lv.drawn > 0 {
		fmt.Fprintf(os.Stdout, "\x1b[%dA\x1b[J", lv.drawn)
	}
	lv.drawn = 0
}

func (lv *whyLive) draw(elapsed time.Duration) {
	lv.mu.Lock()
	p := lv.p
	lv.frame++
	frame := lv.frame
	lv.mu.Unlock()

	decided := map[string]why.Layer{}
	for _, l := range p.Layers {
		decided[l.Name] = l
	}
	// L3 and L4 are measured together, as are TLS and APP: one in flight means
	// both are.
	inFlight := map[string]bool{p.Active: true, why.LayerSelf: true}
	switch p.Active {
	case why.LayerL3:
		inFlight[why.LayerL4] = true
	case why.LayerTLS:
		inFlight[why.LayerApp] = true
	}
	spin := dCyan.Render(spinner[frame%len(spinner)])

	var lines []string
	lines = append(lines, fmt.Sprintf("%s %s %s   %s", dTitle.Render("narc"), dDim.Render("· why ·"),
		dCyan.Render(p.Target), dDim.Render(elapsed.Round(100*time.Millisecond).String())))
	lines = append(lines, "")
	for _, name := range liveOrder {
		var row string
		if l, ok := decided[name]; ok {
			subject := l.Subject
			if subject == "" {
				subject = "—"
			}
			row = fmt.Sprintf("%s %s  %s %s", wLayer.Render(pad3(name)), dDim.Render(padRight(subject, 34)),
				whyMark(l.Status), whyDetail(l))
		} else if inFlight[name] && (p.Active != "" || name == why.LayerSelf) {
			row = fmt.Sprintf("%s %s  %s %s", wLayer.Render(pad3(name)), dDim.Render(padRight("", 34)),
				spin, dDim.Render(liveDoing(name, p)))
		} else {
			row = fmt.Sprintf("%s %s  %s", dDim.Render(pad3(name)), padRight("", 34), dDim.Render("·"))
		}
		// One screen line per row, always: a wrapped row would throw off the
		// count of lines to move back over on the next frame.
		if lv.width > 0 {
			row = ansi.Truncate(row, lv.width-1, "…")
		}
		lines = append(lines, row)
	}

	var b strings.Builder
	if lv.drawn > 0 {
		fmt.Fprintf(&b, "\x1b[%dA", lv.drawn)
	}
	for _, l := range lines {
		b.WriteString("\x1b[2K")
		b.WriteString(l)
		b.WriteByte('\n')
	}
	os.Stdout.WriteString(b.String())
	lv.drawn = len(lines)
}

// liveDoing says what an in-flight layer is waiting on.
func liveDoing(name string, p why.Progress) string {
	switch name {
	case why.LayerDNS:
		return "resolving…"
	case why.LayerL3:
		if p.IP != "" {
			return "pinging " + p.IP + "…"
		}
		return "pinging…"
	case why.LayerL4:
		return "connecting…"
	case why.LayerTLS:
		return "handshaking…"
	case why.LayerApp:
		if p.Active == why.LayerApp {
			return "timing a request…" // TLS is decided; this is the GET
		}
		return "asking the service what it is…"
	case why.LayerDep:
		return "checking the dependency…"
	case why.LayerSelf:
		return "reading this host's sockets…"
	}
	return "…"
}
