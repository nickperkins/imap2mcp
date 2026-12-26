package engine_test

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/imap2mcp/sidecar/internal/engine"
	"github.com/imap2mcp/sidecar/internal/imapx"
	"github.com/imap2mcp/sidecar/internal/testimap"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func guardEngine(t *testing.T, srv *testimap.Server) (*engine.Engine, *fakeClock) {
	clk := &fakeClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	e := newEngine(t, srv, func(o *engine.Options) {
		o.AuthStrikes = 3
		o.AuthCooldown = 30 * time.Second
		o.Now = clk.Now
	})
	return e, clk
}

func TestTransientLoginRefusalDoesNotLatchUntilConfirmed(t *testing.T) {
	srv := testimap.New(t)
	e, clk := guardEngine(t, srv)
	srv.SetRejectLogin(true)

	refused := func(err error) {
		t.Helper()
		assertCode(t, err, engine.CodeUpstream)
		m := strings.ToLower(err.Error())
		if !(strings.Contains(m, "refused the login") || strings.Contains(m, "paused after a recent refusal")) || strings.Contains(m, "authentication failed") || strings.Contains(m, "login failed") || strings.Contains(m, "invalid credentials") {
			t.Fatalf("unexpected message %q", err)
		}
	}

	refused(e.Open(ctx(), "mb1", creds(srv))) // strike 1, cooldown 30 s
	if n := srv.Logins(); n != 1 {
		t.Fatalf("logins %d", n)
	}
	if st := e.Status("mb1"); st.State == "auth_failed" {
		t.Fatalf("latched after one refusal: %+v", st)
	}
	clk.Advance(20 * time.Second)
	refused(e.Open(ctx(), "mb1", creds(srv))) // still cooling down: no dial
	if n := srv.Logins(); n != 1 {
		t.Fatalf("dialed during cooldown: %d", n)
	}

	clk.Advance(11 * time.Second)
	refused(e.Open(ctx(), "mb1", creds(srv))) // strike 2, cooldown 2 min
	if n := srv.Logins(); n != 2 {
		t.Fatalf("logins %d", n)
	}
	clk.Advance(90 * time.Second)
	refused(e.Open(ctx(), "mb1", creds(srv)))
	if n := srv.Logins(); n != 2 {
		t.Fatalf("dialed during second cooldown: %d", n)
	}

	clk.Advance(31 * time.Second)
	err := e.Open(ctx(), "mb1", creds(srv)) // strike 3 latches
	assertCode(t, err, engine.CodeUpstream)
	if !strings.Contains(err.Error(), "authentication failed") {
		t.Fatalf("third refusal: %v", err)
	}
	if n := srv.Logins(); n != 3 {
		t.Fatalf("logins %d", n)
	}
	if st := e.Status("mb1"); st.State != "auth_failed" {
		t.Fatalf("status %+v", st)
	}
	clk.Advance(time.Hour)
	assertCode(t, e.Open(ctx(), "mb1", creds(srv)), engine.CodeUpstream)
	if n := srv.Logins(); n != 3 {
		t.Fatalf("contacted the server while latched: %d", n)
	}

	// Retry clears the guard: one new attempt is allowed.
	e.Retry("mb1")
	srv.SetRejectLogin(false)
	if err := e.Open(ctx(), "mb1", creds(srv)); err != nil {
		t.Fatal(err)
	}
}

func TestGuardSurvivesFailedOpensAndPasswordChangeResetsIt(t *testing.T) {
	srv := testimap.New(t)
	e, clk := guardEngine(t, srv)
	bad := creds(srv)
	bad.Pass = "wrong-password"
	for i := 0; i < 3; i++ {
		_ = e.Open(ctx(), "mb1", bad)
		clk.Advance(5 * time.Minute)
	}
	n := srv.Logins()
	if n != 3 {
		t.Fatalf("logins %d, want 3", n)
	}
	for i := 0; i < 5; i++ {
		_ = e.Open(ctx(), "mb1", bad)
		clk.Advance(5 * time.Minute)
	}
	if srv.Logins() != n {
		t.Fatalf("kept contacting the server after the latch: %d -> %d", n, srv.Logins())
	}
	if err := e.Open(ctx(), "mb1", creds(srv)); err != nil { // corrected password: fresh guard
		t.Fatal(err)
	}
}

func TestOpenIgnoresIPOnlyChange(t *testing.T) {
	srv := testimap.New(t)
	seed(srv, "INBOX", 5)
	e, _ := guardEngine(t, srv)
	open(t, e, srv)
	if _, err := e.Sync(ctx(), "mb1", "INBOX", "auto"); err != nil {
		t.Fatal(err)
	}
	logins := srv.Logins()

	cr := creds(srv)
	cr.IP = "localhost" // a different address of the same server
	if err := e.Open(ctx(), "mb1", cr); err != nil {
		t.Fatal(err)
	}
	if srv.Logins() != logins {
		t.Fatalf("IP change caused a new login: %d -> %d", logins, srv.Logins())
	}
	r, err := e.Sync(ctx(), "mb1", "INBOX", "auto")
	if err != nil || r.Fetched != 0 || r.Count != 5 {
		t.Fatalf("cache lost on IP change: %+v %v", r, err)
	}
	// Future dials use the new IP.
	srv.DropAll()
	waitFor(t, 5*time.Second, "dial via the new IP", func() bool {
		_, err := e.ListFolders(ctx(), "mb1")
		return err == nil && srv.Logins() > logins
	})
}

func TestSameEndpointIgnoresIP(t *testing.T) {
	a := imapx.Creds{Host: "h", IP: "1.1.1.1", Port: 993, User: "u"}
	b := a
	b.IP = "2.2.2.2"
	if !a.SameEndpoint(b) {
		t.Fatal("IP must not be part of the identity")
	}
	b.User = "v"
	if a.SameEndpoint(b) {
		t.Fatal("user is part of the identity")
	}
}

func TestLoginUsesSASLPlainWhenAdvertised(t *testing.T) {
	srv := testimap.New(t)
	e, _ := guardEngine(t, srv)
	srv.SetRejectLoginCommand(true) // like a provider that refuses LOGIN but accepts SASL
	if err := e.Open(ctx(), "mb1", creds(srv)); err != nil {
		t.Fatal(err)
	}
	if _, err := e.ListFolders(ctx(), "mb1"); err != nil {
		t.Fatal(err)
	}
	if srv.LoginCommands() != 0 || srv.AuthAttempts() < 1 {
		t.Fatalf("LOGIN commands %d, AUTHENTICATE attempts %d", srv.LoginCommands(), srv.AuthAttempts())
	}
}

func TestLoginCommandWhenPlainNotAdvertised(t *testing.T) {
	srv := testimap.New(t)
	e, _ := guardEngine(t, srv)
	srv.SetNoAuthPlain(true)
	if err := e.Open(ctx(), "mb1", creds(srv)); err != nil {
		t.Fatal(err)
	}
	if _, err := e.ListFolders(ctx(), "mb1"); err != nil {
		t.Fatal(err)
	}
	if srv.AuthAttempts() != 0 || srv.LoginCommands() < 1 {
		t.Fatalf("LOGIN commands %d, AUTHENTICATE attempts %d", srv.LoginCommands(), srv.AuthAttempts())
	}
}

func TestRefusedAuthenticateCountsOneStrikeWithoutLoginFallback(t *testing.T) {
	srv := testimap.New(t)
	e, _ := guardEngine(t, srv)
	srv.SetRejectLogin(true)
	assertCode(t, e.Open(ctx(), "mb1", creds(srv)), engine.CodeUpstream)
	if srv.AuthAttempts() != 1 || srv.LoginCommands() != 0 || srv.LoginFailures() != 1 {
		t.Fatalf("auth %d, login cmds %d, failures %d", srv.AuthAttempts(), srv.LoginCommands(), srv.LoginFailures())
	}
}

func TestRefusedLoginIsLoggedWithServerReplyAndCooldownIsDeferred(t *testing.T) {
	srv := testimap.New(t)
	var mu sync.Mutex
	var lines []string
	e, clk := func() (*engine.Engine, *fakeClock) {
		clk := &fakeClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
		return newEngine(t, srv, func(o *engine.Options) {
			o.AuthStrikes = 3
			o.AuthCooldown = 30 * time.Second
			o.Now = clk.Now
			o.Logf = func(f string, a ...any) {
				mu.Lock()
				lines = append(lines, fmt.Sprintf(f, a...))
				mu.Unlock()
			}
		}), clk
	}()
	srv.SetRejectLogin(true)
	logs := func() string { mu.Lock(); defer mu.Unlock(); return strings.Join(lines, "\n") }

	err := e.Open(ctx(), "mb1", creds(srv))
	assertCode(t, err, engine.CodeUpstream)
	if !strings.Contains(err.Error(), "refused the login") || !strings.Contains(err.Error(), "(server code: AUTHENTICATIONFAILED)") {
		t.Fatalf("refusal message %q", err)
	}
	out := logs()
	for _, want := range []string{
		"mailbox=mb1", "host=mail.example.test", `method="AUTHENTICATE PLAIN (no SASL-IR)"`, "status=NO",
		`code="AUTHENTICATIONFAILED"`, "text=", "auth_rejection=true", "strike=1/3", "latched=false",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("log lacks %q:\n%s", want, out)
		}
	}
	t.Logf("log line: %s", out)
	if strings.Contains(out, testimap.Pass) || strings.Contains(out, testimap.User) {
		t.Fatalf("log leaks credentials:\n%s", out)
	}

	clk.Advance(10 * time.Second)
	n := srv.Logins()
	err = e.Open(ctx(), "mb1", creds(srv))
	assertCode(t, err, engine.CodeUpstream)
	if !strings.Contains(err.Error(), "paused after a recent refusal") || strings.Contains(err.Error(), "refused the login") {
		t.Fatalf("cooldown message %q", err)
	}
	if srv.Logins() != n {
		t.Fatal("server contacted during cooldown")
	}
	for _, raw := range []error{imapx.ErrLoginDeferred, imapx.ErrLoginRefused} {
		if got := engine.ErrorCode(raw); got != "LOGIN_REFUSED" {
			t.Fatalf("code %s for %v", got, raw)
		}
	}
}

// Two opens of the same mailbox at once build two accounts that share the
// mailbox's guard, so the server still sees one login attempt.
func TestConcurrentOpensShareOneRefusedLogin(t *testing.T) {
	srv := testimap.New(t)
	e, _ := guardEngine(t, srv)
	srv.SetRejectLogin(true)
	srv.SetLoginDelay(100 * time.Millisecond) // both opens are waiting before the first answer
	errs := make(chan error, 2)
	for range 2 {
		go func() { errs <- e.Open(ctx(), "mb1", creds(srv)) }()
	}
	for range 2 {
		err := <-errs
		assertCode(t, err, engine.CodeUpstream)
		if !strings.Contains(err.Error(), "refused the login") {
			t.Fatalf("open: %v", err)
		}
	}
	if n := srv.Logins(); n != 1 {
		t.Fatalf("%d login attempts for two opens, want 1", n)
	}
}

// After a connection loss a burst of tool calls that all need a new connection
// while the server refuses logins makes one attempt, one strike, and each call
// gets the refusal error.
func TestBurstAfterConnectionLossMakesOneLoginAttempt(t *testing.T) {
	srv := testimap.New(t)
	e, clk := guardEngine(t, srv)
	open(t, e, srv)
	srv.SetRejectLogin(true)
	srv.SetLoginDelay(100 * time.Millisecond)
	srv.DropAll()
	logins := srv.Logins()

	// The pooled connection is dead; calls until one has to log in (strike 1).
	for i := 0; i < 5 && srv.Logins() == logins; i++ {
		_, _ = e.ListFolders(ctx(), "mb1")
	}
	if n := srv.Logins(); n != logins+1 {
		t.Fatalf("%d login attempts while probing, want 1", n-logins)
	}

	clk.Advance(time.Minute) // cooldown over: the next attempt is strike 2
	const calls = 3          // within the connection limit, so every call waits for the login itself
	errs := make(chan error, calls)
	for range calls {
		go func() { _, err := e.ListFolders(ctx(), "mb1"); errs <- err }()
	}
	for range calls {
		err := <-errs
		assertCode(t, err, engine.CodeUpstream)
		if !strings.Contains(err.Error(), "refused the login") {
			t.Fatalf("call: %v", err)
		}
	}
	if n := srv.Logins(); n != logins+2 {
		t.Fatalf("%d login attempts for the burst, want 1", n-logins-1)
	}
	if srv.MaxConcurrentLogins() != 1 {
		t.Fatalf("%d logins in flight at once", srv.MaxConcurrentLogins())
	}
}
