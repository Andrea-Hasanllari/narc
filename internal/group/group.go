// Package group runs functions side by side without letting one of them take
// the whole program down.
package group

import (
	"fmt"
	"runtime/debug"
	"sync"
)

// Group is a sync.WaitGroup for work that reads what other machines sent. A
// panic in a goroutine ends the process whatever its parent recovers from, with
// exit status 2, which is narc's "broken". Here it is kept, and raised again in
// Wait, where the caller's own recover can report that the check failed. The
// zero value is ready to use.
type Group struct {
	wg    sync.WaitGroup
	once  sync.Once
	panic *Panic
}

// Panic is what Wait panics with: the first value, and where it came from.
type Panic struct {
	Value any
	Stack []byte
}

func (p *Panic) Error() string { return fmt.Sprint(p.Value) }

// Go runs f in a goroutine of its own.
func (g *Group) Go(f func()) {
	g.wg.Go(func() {
		defer func() {
			if v := recover(); v != nil {
				g.once.Do(func() {
					if p, ok := v.(*Panic); ok { // from a group inside this one
						g.panic = p
						return
					}
					g.panic = &Panic{Value: v, Stack: debug.Stack()}
				})
			}
		}()
		f()
	})
}

// Wait returns when every function has. If one of them panicked, so does Wait.
func (g *Group) Wait() {
	g.wg.Wait()
	if g.panic != nil {
		panic(g.panic)
	}
}
