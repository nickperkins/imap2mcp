package imapx

import (
	"context"
	"crypto/tls"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2/imapclient"
	"github.com/imap2mcp/sidecar/internal/testimap"
)

// stepClock is a guard clock the tests move by hand.
type stepClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *stepClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *stepClock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// loginTestAccount is an account for srv; a nil guard creates a default one.
func loginTestAccount(t *testing.T, srv *testimap.Server, g *AuthGuard) *Account {
	t.Helper()
	cr := Creds{Host: "mail.example.test", IP: srv.IP, Port: srv.Port, ServerName: testimap.ServerName, User: testimap.User, Pass: testimap.Pass}
	a := NewAccountWithGuard(cr, func(sn string) *tls.Config {
		return &tls.Config{RootCAs: srv.CAPool, ServerName: sn, MinVersion: tls.VersionTLS12}
	}, g)
	t.Cleanup(a.Close)
	return a
}

// burst runs fn(0..n-1) at the same moment and returns the errors.
func burst(n int, fn func(i int) error) []error {
	errs := make([]error, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs[i] = fn(i)
		}()
	}
	close(start)
	wg.Wait()
	return errs
}

func eventually(t *testing.T, d time.Duration, what string, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatalf("timeout after %s waiting for %s", d, what)
}

// poolSettled waits until every pooled connection is parked and counted once:
// no slot leaked by a failed or abandoned acquire.
func poolSettled(t *testing.T, a *Account) {
	t.Helper()
	eventually(t, 5*time.Second, "every pool slot to be accounted for", func() bool {
		a.mu.Lock()
		defer a.mu.Unlock()
		return a.open == len(a.idle)
	})
}

func noop(ctx context.Context, a *Account) error {
	return a.with(ctx, func(c *imapclient.Client) error { return c.Noop().Wait() })
}

// refusal reports whether err is what a caller gets while the server refuses
// logins: the refusal itself, or the pause that follows it. Callers queued for
// a connection slot rather than for the login only meet the pause.
func refusal(err error) bool {
	return errors.Is(err, ErrLoginRefused) || errors.Is(err, ErrLoginDeferred)
}

// N callers that all need a connection while the server refuses the login make
// one attempt per strike, not N.
func TestConcurrentCallersMakeOneLoginAttemptPerStrike(t *testing.T) {
	srv := testimap.New(t)
	srv.SetRejectLogin(true)
	srv.SetLoginDelay(100 * time.Millisecond) // the whole burst is waiting before the first answer
	clk := &stepClock{t: time.Unix(1000, 0)}
	a := loginTestAccount(t, srv, NewAuthGuard(3, 30*time.Second, clk.now))
	verify := func(int) error { return a.Verify(context.Background()) }
	const n = 12

	for i, err := range burst(n, verify) { // strike 1
		if !refusal(err) {
			t.Fatalf("strike 1, caller %d: %v", i, err)
		}
	}
	if got := srv.Logins(); got != 1 {
		t.Fatalf("%d login attempts for one strike, want 1", got)
	}

	for i, err := range burst(n, verify) { // cooling down: nobody contacts the server
		if !errors.Is(err, ErrLoginDeferred) {
			t.Fatalf("caller %d during cooldown: %v", i, err)
		}
	}
	if got := srv.Logins(); got != 1 {
		t.Fatalf("server contacted during the cooldown: %d attempts", got)
	}

	clk.advance(31 * time.Second)
	for i, err := range burst(n, verify) { // strike 2
		if !refusal(err) {
			t.Fatalf("strike 2, caller %d: %v", i, err)
		}
	}
	if got := srv.Logins(); got != 2 {
		t.Fatalf("%d login attempts after two strikes, want 2", got)
	}

	clk.advance(3 * time.Minute)
	for i, err := range burst(n, verify) { // strike 3 latches; everyone hears about it
		if !errors.Is(err, ErrAuth) {
			t.Fatalf("strike 3, caller %d: %v", i, err)
		}
	}
	if got := srv.Logins(); got != 3 || !a.AuthFailed() {
		t.Fatalf("%d login attempts after three strikes (latched=%t), want 3", got, a.AuthFailed())
	}

	for i, err := range burst(n, verify) { // latched: no contact at all
		if !errors.Is(err, ErrAuth) {
			t.Fatalf("latched, caller %d: %v", i, err)
		}
	}
	if got := srv.Logins(); got != 3 {
		t.Fatalf("server contacted while latched: %d attempts", got)
	}
	if got := srv.MaxConcurrentLogins(); got != 1 {
		t.Fatalf("%d logins were in flight at once", got)
	}
	poolSettled(t, a)
}

// Callers waiting for the login in flight fail with the error it failed with,
// without contacting the server.
func TestWaitersFailWithTheLeadersRefusal(t *testing.T) {
	srv := testimap.New(t)
	srv.SetRejectLogin(true)
	srv.SetLoginDelay(100 * time.Millisecond)
	a := loginTestAccount(t, srv, nil)
	errs := burst(maxPoolConns, func(int) error { return a.Verify(context.Background()) })
	for i, err := range errs {
		if !errors.Is(err, ErrLoginRefused) || err.Error() != errs[0].Error() {
			t.Fatalf("caller %d: %v, want the leader's refusal %q", i, err, errs[0])
		}
	}
	if got := srv.Logins(); got != 1 {
		t.Fatalf("%d login attempts, want 1", got)
	}
	poolSettled(t, a)
}

// Watchers and pooled callers are one population: a reconnect storm after a
// server restart is still a single login attempt.
func TestWatchersAndPoolShareOneLogin(t *testing.T) {
	srv := testimap.New(t)
	srv.SetRejectLogin(true)
	srv.SetLoginDelay(100 * time.Millisecond)
	a := loginTestAccount(t, srv, NewAuthGuard(3, 30*time.Second, (&stepClock{t: time.Unix(1000, 0)}).now))
	errs := burst(8, func(i int) error {
		if i%2 == 0 {
			return a.Verify(context.Background())
		}
		w, err := a.OpenWatch(context.Background(), "INBOX", 5*time.Second)
		if w != nil {
			w.Close()
		}
		return err
	})
	for i, err := range errs {
		if !refusal(err) {
			t.Fatalf("caller %d: %v", i, err)
		}
	}
	if got := srv.Logins(); got != 1 {
		t.Fatalf("%d login attempts, want 1", got)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.watching != 0 {
		t.Fatalf("failed watch opens leaked %d watch slots", a.watching)
	}
}

// With a healthy server logins are still one at a time, waiters reuse the
// connections that get parked, and nothing exceeds the limit.
func TestHealthyBurstLogsInOneAtATimeAndReusesConnections(t *testing.T) {
	srv := testimap.New(t)
	srv.SetLoginDelay(50 * time.Millisecond)
	a := loginTestAccount(t, srv, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for i, err := range burst(4*maxPoolConns, func(int) error { return noop(ctx, a) }) {
		if err != nil {
			t.Fatalf("caller %d: %v", i, err)
		}
	}
	if got := srv.MaxConcurrentLogins(); got != 1 {
		t.Fatalf("%d logins were in flight at once", got)
	}
	if got := srv.Logins(); got < 1 || got > maxPoolConns {
		t.Fatalf("%d logins for %d callers, want at most %d (one per connection)", got, 4*maxPoolConns, maxPoolConns)
	}
	poolSettled(t, a)
}

// A leader that gives up (its context ended) says nothing about the server:
// the callers waiting for it log in themselves instead of inheriting its error.
func TestLeaderCancellationIsNotSharedWithWaiters(t *testing.T) {
	srv := testimap.New(t)
	srv.SetLoginDelay(400 * time.Millisecond)
	a := loginTestAccount(t, srv, nil)
	leaderCtx, cancelLeader := context.WithCancel(context.Background())
	defer cancelLeader()
	leader := make(chan error, 1)
	go func() { leader <- a.Verify(leaderCtx) }()
	eventually(t, 5*time.Second, "the leader's login to reach the server", func() bool { return srv.Logins() == 1 })

	waiter := make(chan error, 1)
	go func() { waiter <- a.Verify(context.Background()) }()
	time.Sleep(100 * time.Millisecond) // the waiter is queued behind the leader's login
	cancelLeader()

	if err := <-leader; !errors.Is(err, context.Canceled) {
		t.Fatalf("leader: %v", err)
	}
	if err := <-waiter; err != nil {
		t.Fatalf("waiter inherited the leader's cancellation: %v", err)
	}
	if got := srv.Logins(); got != 2 {
		t.Fatalf("%d login attempts, want the leader's and the waiter's", got)
	}
	poolSettled(t, a)
}

// A caller waiting for someone else's login stops at its own context, long
// before that login finishes, and leaves no slot behind.
func TestCallerWaitingForALoginStopsAtItsContext(t *testing.T) {
	srv := testimap.New(t)
	srv.SetLoginDelay(600 * time.Millisecond)
	a := loginTestAccount(t, srv, nil)
	leader := make(chan error, 1)
	go func() { leader <- a.Verify(context.Background()) }()
	eventually(t, 5*time.Second, "the leader's login to reach the server", func() bool { return srv.Logins() == 1 })

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := a.Verify(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waiter: %v", err)
	}
	select {
	case <-leader:
		t.Fatal("the waiter returned only after the login it was waiting for had finished")
	default:
	}
	if err := <-leader; err != nil {
		t.Fatal(err)
	}
	if got := srv.Logins(); got != 1 {
		t.Fatalf("the cancelled waiter made a login attempt: %d", got)
	}
	poolSettled(t, a)
}

// More callers than connections queue up; none gets a connection beyond the
// limit, a waiter stops at its context, and watchers are not held up by a
// saturated pool.
func TestPoolNeverHoldsMoreThanTheLimit(t *testing.T) {
	srv := testimap.New(t)
	a := loginTestAccount(t, srv, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	n := 3 * maxPoolConns
	release := make(chan struct{})
	var running, peak atomic.Int64
	done := make(chan error, n)
	for range n {
		go func() {
			done <- a.with(ctx, func(*imapclient.Client) error {
				cur := running.Add(1)
				for {
					p := peak.Load()
					if cur <= p || peak.CompareAndSwap(p, cur) {
						break
					}
				}
				<-release
				running.Add(-1)
				return nil
			})
		}()
	}
	eventually(t, 10*time.Second, "the pool to fill up", func() bool { return running.Load() == maxPoolConns })
	time.Sleep(200 * time.Millisecond) // the others must stay queued
	if got := running.Load(); got != maxPoolConns {
		t.Fatalf("%d operations running, want %d", got, maxPoolConns)
	}
	if got := srv.Open(); got != maxPoolConns {
		t.Fatalf("server has %d connections open, want %d", got, maxPoolConns)
	}

	waitCtx, cancelWait := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancelWait()
	t0 := time.Now()
	if err := a.Verify(waitCtx); !errors.Is(err, context.DeadlineExceeded) || time.Since(t0) > 2*time.Second {
		t.Fatalf("waiting for a slot: %v after %s", err, time.Since(t0))
	}

	w, err := a.OpenWatch(ctx, "INBOX", 5*time.Second) // watchers have a budget of their own
	if err != nil {
		t.Fatalf("watcher starved by the saturated pool: %v", err)
	}
	defer w.Close()
	if got := srv.Open(); got != maxPoolConns+1 {
		t.Fatalf("server has %d connections open, want %d pooled + 1 watch", got, maxPoolConns)
	}

	close(release)
	for range n {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if got := peak.Load(); got != maxPoolConns {
		t.Fatalf("peak concurrency %d, want %d", got, maxPoolConns)
	}
	poolSettled(t, a)
}

// Every watcher keeps a slot until its connection is closed, and a pool with
// all watch slots taken still serves operations: syncs triggered by a watcher
// never wait for the watchers.
func TestWatchSlotsAreLimitedAndFreedOnClose(t *testing.T) {
	srv := testimap.New(t)
	a := loginTestAccount(t, srv, nil)
	ctx := context.Background()
	var ws []*Watch
	for range MaxWatchConns {
		w, err := a.OpenWatch(ctx, "INBOX", 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer w.Close()
		ws = append(ws, w)
	}

	if err := noop(ctx, a); err != nil {
		t.Fatalf("pool blocked by the watchers: %v", err)
	}
	t0 := time.Now()
	_, err := a.OpenWatch(ctx, "INBOX", 150*time.Millisecond)
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(t0) > 2*time.Second {
		t.Fatalf("watch over the limit: %v after %s", err, time.Since(t0))
	}
	if got := srv.Open(); got != MaxWatchConns+1 {
		t.Fatalf("server has %d connections open, want %d watches + 1 pooled", got, MaxWatchConns)
	}

	ws[0].Close()
	ws[0].Close() // closing twice gives the slot back once
	w, err := a.OpenWatch(ctx, "INBOX", 5*time.Second)
	if err != nil {
		t.Fatalf("no slot after a watch was closed: %v", err)
	}
	defer w.Close()
	if _, err := a.OpenWatch(ctx, "INBOX", 150*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a double Close freed a second slot: %v", err)
	}
}

// A connection the server dropped while it was parked frees its slot.
func TestDroppedParkedConnectionFreesItsSlot(t *testing.T) {
	srv := testimap.New(t)
	a := loginTestAccount(t, srv, nil)
	ctx := context.Background()
	// Park as many connections as the pool holds: hold maxPoolConns operations
	// open at once, then let them all finish.
	release := make(chan struct{})
	started := make(chan struct{}, maxPoolConns)
	var wg sync.WaitGroup
	for range maxPoolConns {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = a.with(ctx, func(*imapclient.Client) error { started <- struct{}{}; <-release; return nil })
		}()
	}
	for range maxPoolConns {
		<-started
	}
	close(release)
	wg.Wait()
	poolSettled(t, a)
	srv.DropAll()
	eventually(t, 5*time.Second, "the pooled connections to be seen closed", func() bool {
		a.mu.Lock()
		defer a.mu.Unlock()
		for _, c := range a.idle {
			select {
			case <-c.c.Closed():
			default:
				return false
			}
		}
		return true
	})
	for i := range 2 * maxPoolConns { // each of these must get a fresh connection, not wait for a dead slot
		c, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := noop(c, a)
		cancel()
		if err != nil {
			t.Fatalf("call %d after the drop: %v", i, err)
		}
	}
	poolSettled(t, a)
}
