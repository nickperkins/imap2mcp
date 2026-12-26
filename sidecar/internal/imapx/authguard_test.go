package imapx

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestAuthGuardStrikesCooldownAndReset(t *testing.T) {
	now := time.Unix(1000, 0)
	g := NewAuthGuard(3, 30*time.Second, func() time.Time { return now })
	if err := g.admit(); err != nil {
		t.Fatal(err)
	}
	if g.reject() {
		t.Fatal("latched on strike 1")
	}
	if !errors.Is(g.admit(), ErrLoginDeferred) {
		t.Fatal("no cooldown after strike 1")
	}
	now = now.Add(31 * time.Second)
	if err := g.admit(); err != nil {
		t.Fatal(err)
	}
	g.ok() // successful login resets the strikes
	if err := g.admit(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if g.reject() {
			t.Fatalf("latched on strike %d after reset", i+1)
		}
		now = now.Add(5 * time.Minute)
	}
	if !g.reject() || !g.Latched() {
		t.Fatal("third strike must latch")
	}
	if !errors.Is(g.admit(), ErrAuth) {
		t.Fatal("latched guard must return ErrAuth")
	}
	g.Clear()
	if g.Latched() || g.admit() != nil {
		t.Fatal("Clear must reset")
	}
}

func TestAuthGuardBurstCountsOnce(t *testing.T) {
	now := time.Unix(1000, 0)
	g := NewAuthGuard(3, 30*time.Second, func() time.Time { return now })
	for i := 0; i < 5; i++ { // five parallel logins refused at once
		if g.reject() {
			t.Fatalf("burst latched at refusal %d", i+1)
		}
	}
	now = now.Add(31 * time.Second)
	if g.reject() {
		t.Fatal("second strike must not latch")
	}
	now = now.Add(3 * time.Minute)
	if !g.reject() {
		t.Fatal("third spaced strike must latch")
	}
}

type beginResult struct {
	f   *loginFlight
	err error
}

// beginAsync calls g.begin in the background.
func beginAsync(ctx context.Context, g *AuthGuard) <-chan beginResult {
	ch := make(chan beginResult, 1)
	go func() {
		f, err := g.begin(ctx)
		ch <- beginResult{f, err}
	}()
	return ch
}

func requireBlocked(t *testing.T, ch <-chan beginResult) {
	t.Helper()
	select {
	case r := <-ch:
		t.Fatalf("begin returned (%v, %v) while a login was in flight", r.f, r.err)
	case <-time.After(50 * time.Millisecond):
	}
}

func requireResult(t *testing.T, ch <-chan beginResult) beginResult {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(5 * time.Second):
		t.Fatal("begin did not return after the login ended")
		return beginResult{}
	}
}

func TestBeginHoldsBackCallersAndSharesTheFailure(t *testing.T) {
	g := NewAuthGuard(3, 30*time.Second, nil)
	ctx := context.Background()
	f, err := g.begin(ctx)
	if f == nil || err != nil {
		t.Fatalf("first begin: %v, %v", f, err)
	}
	waiter := beginAsync(ctx, g)
	requireBlocked(t, waiter)

	boom := errors.New("boom")
	g.end(f, boom)
	if r := requireResult(t, waiter); r.f != nil || r.err != boom {
		t.Fatalf("waiter got (%v, %v), want the leader's error and no reservation", r.f, r.err)
	}

	// Nothing is left reserved: the next caller leads.
	f, err = g.begin(ctx)
	if f == nil || err != nil {
		t.Fatalf("begin after the login ended: %v, %v", f, err)
	}
	g.end(f, nil)
}

func TestBeginTellsWaitersToLookAgainAfterASuccessfulLogin(t *testing.T) {
	g := NewAuthGuard(3, 30*time.Second, nil)
	ctx := context.Background()
	f, _ := g.begin(ctx)
	waiter := beginAsync(ctx, g)
	requireBlocked(t, waiter)
	g.ok()
	g.end(f, nil)
	if r := requireResult(t, waiter); r.f != nil || r.err != nil {
		t.Fatalf("waiter got (%v, %v), want (nil, nil): the login succeeded, nothing to share", r.f, r.err)
	}
}

func TestBeginWaiterStopsAtItsContext(t *testing.T) {
	g := NewAuthGuard(3, 30*time.Second, nil)
	f, _ := g.begin(context.Background())
	ctx, cancel := context.WithCancel(context.Background())
	waiter := beginAsync(ctx, g)
	requireBlocked(t, waiter)
	cancel()
	if r := requireResult(t, waiter); r.f != nil || !errors.Is(r.err, context.Canceled) {
		t.Fatalf("waiter got (%v, %v)", r.f, r.err)
	}
	g.end(f, nil) // the login itself is unaffected
	if f, err := g.begin(context.Background()); f == nil || err != nil {
		t.Fatalf("begin after the login ended: %v, %v", f, err)
	}
}

func TestBeginRefusedByCooldownOrLatchReservesNothing(t *testing.T) {
	now := time.Unix(1000, 0)
	g := NewAuthGuard(2, 30*time.Second, func() time.Time { return now })
	ctx := context.Background()
	f, _ := g.begin(ctx)
	g.rejectN() // strike 1: cooldown
	g.end(f, ErrLoginRefused)

	if f, err := g.begin(ctx); f != nil || !errors.Is(err, ErrLoginDeferred) {
		t.Fatalf("begin during the cooldown: %v, %v", f, err)
	}
	now = now.Add(31 * time.Second)
	f, err := g.begin(ctx) // the refused begin left nothing behind
	if f == nil || err != nil {
		t.Fatalf("begin after the cooldown: %v, %v", f, err)
	}
	if _, latched := g.rejectN(); !latched { // strike 2 latches
		t.Fatal("second strike must latch")
	}
	g.end(f, ErrAuth)

	if f, err := g.begin(ctx); f != nil || !errors.Is(err, ErrAuth) {
		t.Fatalf("begin while latched: %v, %v", f, err)
	}
	g.Clear()
	if f, err := g.begin(ctx); f == nil || err != nil {
		t.Fatalf("begin after Clear: %v, %v", f, err)
	}
}

func TestDeferredAndRefusedAreDistinct(t *testing.T) {
	if errors.Is(ErrLoginDeferred, ErrLoginRefused) || errors.Is(ErrLoginRefused, ErrLoginDeferred) {
		t.Fatal("sentinels must differ")
	}
	e := &loginRefused{code: "AUTHENTICATIONFAILED"}
	if !errors.Is(e, ErrLoginRefused) {
		t.Fatal("coded refusal must match ErrLoginRefused")
	}
}
