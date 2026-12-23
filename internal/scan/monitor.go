package scan

import (
	"context"
	"sync"
	"time"
)

// Sample is one ping result for one host at one monitor tick.
type Sample struct {
	IP   string        `json:"ip"`
	Up   bool          `json:"up"`
	RTT  time.Duration `json:"rtt_ns"`
	Time time.Time     `json:"time"`
}

// Monitor repeatedly pings a fixed set of hosts at a fixed interval, streaming
// one Sample per host per tick until the context is cancelled. Unlike a sweep,
// it pings once per tick (PingCount 1) on purpose: a dropped packet is the
// signal we want to surface, not something to retry away.
type Monitor struct {
	IPs      []string
	Interval time.Duration
	Opts     Options
}

// Run starts the monitor loop and returns a channel of samples, closed when ctx
// is cancelled. The first round fires immediately so the heatmap fills at once.
func (mo *Monitor) Run(ctx context.Context) <-chan Sample {
	out := make(chan Sample)
	go func() {
		defer close(out)
		t := time.NewTicker(mo.Interval)
		defer t.Stop()
		mo.round(ctx, out)
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				mo.round(ctx, out)
			}
		}
	}()
	return out
}

// round pings every host once, in parallel, and emits a Sample for each.
func (mo *Monitor) round(ctx context.Context, out chan<- Sample) {
	o := mo.Opts
	o.Ping = true   // the monitor exists to ping; --no-ping doesn't apply here
	o.PingCount = 1 // raw per-tick truth; loss is the signal, not noise
	var wg sync.WaitGroup
	for _, ip := range mo.IPs {
		wg.Add(1)
		go func(ip string) {
			defer wg.Done()
			recv, rtt, _, _ := pingHost(ctx, ip, o)
			select {
			case out <- Sample{IP: ip, Up: recv, RTT: rtt, Time: time.Now()}:
			case <-ctx.Done():
			}
		}(ip)
	}
	wg.Wait()
}
