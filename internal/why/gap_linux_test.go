package why

import (
	"context"
	"net/http"
	"testing"
	"time"
)

// An answer that arrived in full-size segments and then stalled is no blackhole.
// The hole itself needs a path that drops packets: docs/demo/mtuhole.sh.
func TestWhatArrivedIsReadFromAStalledAnswer(t *testing.T) {
	hold := make(chan struct{})
	ip, port := serve(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Write(make([]byte, 200_000))
		w.(http.Flusher).Flush()
		<-hold
	}, false)
	defer close(hold)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	h := probeHTTP(ctx, ip, port, ip, "/", false, 0)
	if !h.stalled() || h.arrived.hole || h.arrived.largest < 1400 {
		t.Errorf("got %+v", h)
	}
}
