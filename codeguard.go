package auth

import "sync"

// codeGuard lets one guess at a time be compared against the open code of a
// purpose and subject in this process. A code survives DefaultCodeMaxAttempts
// wrong guesses only if each guess is counted before the next one is
// compared; the count cannot be written before the comparison inside the
// call's transaction (a wrong guess rolls the transaction back and the count
// with it), and writing it on a second pool connection while the transaction
// holds one is the deadlock a pool of N meets under N concurrent requests. So
// the count still lands after the transaction (AfterTx), and the guard keeps
// a concurrent guess from being compared until it has: a second guess that
// arrives meanwhile is refused as a wrong code without being compared or
// counted.
//
// The guard is per process. With k instances behind a load balancer at most
// k guesses are compared at once, so a code survives at most
// maxAttempts + k - 1 guesses; a burst no longer multiplies the cap.
type codeGuard struct {
	mu   sync.Mutex
	busy map[string]*codeHold
}

// codeHold is one taken guard: the transaction that holds it (nil for a call
// outside one) and how many of its checks hold it. A transaction may check
// the same code more than once (PeekCode, then CheckCode), so the guard is
// re-entrant for the transaction that holds it and released when its last
// check lets go.
type codeHold struct {
	owner *txState
	n     int
}

// codeGuardKey names the open code of purpose for subject. Purposes are
// fixed identifiers without a NUL, so the separator cannot be forged by a
// subject.
func codeGuardKey(purpose Purpose, subject string) string {
	return string(purpose) + "\x00" + subject
}

// try takes the guard for key on behalf of owner (the transaction in the
// call's ctx, or nil), or reports false when another call is comparing a
// guess on that code right now.
func (g *codeGuard) try(key string, owner *txState) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if h, ok := g.busy[key]; ok {
		if owner == nil || h.owner != owner {
			return false
		}
		h.n++
		return true
	}
	if g.busy == nil {
		g.busy = map[string]*codeHold{}
	}
	g.busy[key] = &codeHold{owner: owner, n: 1}
	return true
}

// done releases one hold on key.
func (g *codeGuard) done(key string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if h, ok := g.busy[key]; ok {
		if h.n--; h.n <= 0 {
			delete(g.busy, key)
		}
	}
}
