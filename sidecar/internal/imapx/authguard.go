package imapx

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/emersion/go-imap/v2"
)

// ErrLoginRefused is returned when the server refused a login but the refusal
// is not yet confirmed as bad credentials (or the account is cooling down
// after such a refusal). The message deliberately avoids the words the Node
// layer treats as an authentication failure.
var ErrLoginRefused = errors.New("mail server refused the login; will retry later")

// ErrLoginDeferred is returned during the cooldown that follows a refusal: the
// server was not contacted. Same wording rules as ErrLoginRefused.
var ErrLoginDeferred = errors.New("login paused after a recent refusal by the mail server; will retry later")

// loginRefused is ErrLoginRefused plus, when safe, the server's response code.
type loginRefused struct{ code string }

func (e *loginRefused) Error() string {
	if e.code == "" {
		return ErrLoginRefused.Error()
	}
	return ErrLoginRefused.Error() + " (server code: " + e.code + ")"
}

func (e *loginRefused) Is(target error) bool { return target == ErrLoginRefused }

// safeCodes are response codes that may be echoed in the RPC error message.
// The Node layer matches the message against patterns such as "nonexist" and
// "over quota"; only codes verified not to trip any of them are listed.
var safeCodes = map[string]bool{
	"AUTHENTICATIONFAILED": true, "AUTHORIZATIONFAILED": true, "EXPIRED": true,
	"PRIVACYREQUIRED": true, "CONTACTADMIN": true,
}

func newLoginRefused(err error) error {
	var ie *imap.Error
	if errors.As(err, &ie) && safeCodes[strings.ToUpper(string(ie.Code))] {
		return &loginRefused{code: strings.ToUpper(string(ie.Code))}
	}
	return ErrLoginRefused
}

const (
	DefaultAuthStrikes  = 3
	DefaultAuthCooldown = 30 * time.Second
	maxAuthCooldown     = 30 * time.Minute
)

// AuthGuard decides when repeated login refusals mean "bad credentials".
// Large providers answer a plain NO transiently (rate limits, too many
// sessions), so one refusal must not latch a mailbox: only `strikes`
// consecutive refusals do, each followed by a growing cooldown during which
// the server is not contacted. A guard outlives Account replacement.
//
// The guard also owns the login single-flight of its account: at most one
// login is in flight (see begin), so one real attempt at the server is one
// strike, however many callers need a connection at that moment.
type AuthGuard struct {
	now      func() time.Time
	strikes  int
	cooldown time.Duration

	mu        sync.Mutex
	count     int
	notBefore time.Time
	latched   bool
	flight    *loginFlight // the login in progress, if any
}

// loginFlight is the login attempt in progress. err is set before done is
// closed and says what waiting callers must fail with (nil: nothing to share).
type loginFlight struct {
	done chan struct{}
	err  error
}

// NewAuthGuard creates a guard. Non-positive values select the defaults; a nil
// now uses time.Now.
func NewAuthGuard(strikes int, cooldown time.Duration, now func() time.Time) *AuthGuard {
	if strikes <= 0 {
		strikes = DefaultAuthStrikes
	}
	if cooldown <= 0 {
		cooldown = DefaultAuthCooldown
	}
	if now == nil {
		now = time.Now
	}
	return &AuthGuard{now: now, strikes: strikes, cooldown: cooldown}
}

// Latched reports whether the credentials are confirmed bad.
func (g *AuthGuard) Latched() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.latched
}

// Clear lifts the latch and forgets all strikes.
func (g *AuthGuard) Clear() {
	g.mu.Lock()
	g.latched, g.count, g.notBefore = false, 0, time.Time{}
	g.mu.Unlock()
}

// admit reports whether a login attempt may be made now. It only looks at the
// state; begin is what reserves the attempt.
func (g *AuthGuard) admit() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.admitLocked()
}

func (g *AuthGuard) admitLocked() error {
	if g.latched {
		return ErrAuth
	}
	if !g.notBefore.IsZero() && g.now().Before(g.notBefore) {
		return ErrLoginDeferred
	}
	return nil
}

// begin reserves the account's single login. Every caller that needs a new
// connection (RPCs, background syncs, watchers) goes through it, so the server
// sees one login at a time and a failed one is not repeated by every caller
// that was waiting for a connection.
//
// While another login is in flight begin waits for its outcome (ctx bounds the
// wait) and does not let the caller dial:
//   - the login failed: begin returns the error the leader returned, without
//     contacting the server.
//   - the login succeeded, or ended for a reason of the leader's own (its
//     context was cancelled): begin returns (nil, nil). The caller can look
//     for a pooled connection and otherwise call begin again to log in itself.
//
// With no login in flight begin returns the reservation, or the error of a
// latch or cooldown (nothing is reserved then). The holder must call end
// exactly once, after recording the outcome with ok or rejectN.
func (g *AuthGuard) begin(ctx context.Context) (*loginFlight, error) {
	g.mu.Lock()
	if f := g.flight; f != nil {
		g.mu.Unlock()
		select {
		case <-f.done:
			return nil, f.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if err := g.admitLocked(); err != nil {
		g.mu.Unlock()
		return nil, err
	}
	f := &loginFlight{done: make(chan struct{})}
	g.flight = f
	g.mu.Unlock()
	return f, nil
}

// end releases the reservation. A non-nil shared is the error that callers
// waiting on this login fail with.
func (g *AuthGuard) end(f *loginFlight, shared error) {
	g.mu.Lock()
	g.flight = nil
	g.mu.Unlock()
	f.err = shared
	close(f.done)
}

// reject records a refused login and reports whether it latched. Logins are
// single-flight, so a refusal normally never arrives while a cooldown is
// running; one that does is not a new attempt and does not count again.
func (g *AuthGuard) reject() bool {
	_, latched := g.rejectN()
	return latched
}

// rejectN is reject that also reports the strike count after the call.
func (g *AuthGuard) rejectN() (int, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.latched {
		return g.count, true
	}
	if !g.notBefore.IsZero() && g.now().Before(g.notBefore) {
		return g.count, false
	}
	g.count++
	if g.count >= g.strikes {
		g.latched = true
		return g.count, true
	}
	d := g.cooldown
	for i := 1; i < g.count && d < maxAuthCooldown; i++ {
		d *= 4
	}
	if d > maxAuthCooldown {
		d = maxAuthCooldown
	}
	g.notBefore = g.now().Add(d)
	return g.count, false
}

// ok records a successful login.
func (g *AuthGuard) ok() {
	g.mu.Lock()
	g.count, g.notBefore = 0, time.Time{}
	g.mu.Unlock()
}
