package group

import (
	"strings"
	"sync/atomic"
	"testing"
)

func TestAPanicReachesTheOneWhoWaits(t *testing.T) {
	var done atomic.Int32
	defer func() {
		p, ok := recover().(*Panic)
		if !ok || p.Error() != "bad packet" || !strings.Contains(string(p.Stack), "group_test.go") {
			t.Errorf("got %+v", p)
		}
		if done.Load() != 1 {
			t.Error("Wait did not wait for the others")
		}
	}()
	var outer Group
	outer.Go(func() {
		var inner Group
		inner.Go(func() { panic("bad packet") })
		inner.Wait()
	})
	outer.Go(func() { done.Add(1) })
	outer.Wait()
}

func TestAGroupWithoutTroubleWaits(t *testing.T) {
	var g Group
	var n atomic.Int32
	for range 50 {
		g.Go(func() { n.Add(1) })
	}
	if g.Wait(); n.Load() != 50 {
		t.Errorf("%d of 50", n.Load())
	}
}
