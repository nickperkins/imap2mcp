package engine

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/emersion/go-imap/v2"
	"github.com/imap2mcp/sidecar/internal/imapx"
)

func no(code imap.ResponseCode, text string) error {
	return &imap.Error{Type: imap.StatusResponseTypeNo, Code: code, Text: text}
}

func kindOf(t *testing.T, err error) (int, string) {
	t.Helper()
	var ee *Error
	if !errors.As(upstream(imapx.Creds{User: "u", Pass: "pw-secret"}, err), &ee) {
		t.Fatalf("not an *Error: %v", err)
	}
	return ee.Code, ee.Kind
}

// The server echoes client-supplied folder names in its status text. The text
// must never decide the class: only the response code does.
func TestUpstreamKindIgnoresServerText(t *testing.T) {
	hostile := []string{
		"login failed", "[AUTH] authentication failed", "invalid credentials",
		"over quota", "malformed reply in response", "unknown tag", "imapwire: bad",
	}
	for _, name := range hostile {
		text := "Mailbox doesn't exist: " + name
		code, kind := kindOf(t, fmt.Errorf("select: %w", no(imap.ResponseCodeNonExistent, text)))
		if code != CodeUpstream || kind != KindNotFound {
			t.Errorf("NONEXISTENT %q: code %d kind %q", name, code, kind)
		}
		if got := ErrorCode(no(imap.ResponseCodeNonExistent, text)); got != "NOT_FOUND" {
			t.Errorf("ErrorCode NONEXISTENT %q: %s", name, got)
		}
		// No response code at all: unclassified, however alarming the text.
		if _, kind := kindOf(t, no("", text)); kind != "" {
			t.Errorf("plain NO %q: kind %q", name, kind)
		}
		if got := ErrorCode(no("", text)); got != "UPSTREAM_ERROR" {
			t.Errorf("ErrorCode plain NO %q: %s", name, got)
		}
		// A different code is not overridden by what the text says.
		if _, kind := kindOf(t, no(imap.ResponseCodeServerBug, text)); kind != "" {
			t.Errorf("SERVERBUG %q: kind %q", name, kind)
		}
	}
}

func TestUpstreamKindFromResponseCode(t *testing.T) {
	cases := map[imap.ResponseCode]string{
		imap.ResponseCodeAuthenticationFailed: KindAuthFailed,
		imap.ResponseCodeAuthorizationFailed:  KindAuthFailed,
		imap.ResponseCodeNonExistent:          KindNotFound,
		imap.ResponseCodeTryCreate:            KindNotFound,
		imap.ResponseCodeOverQuota:            KindQuotaExceeded,
		imap.ResponseCodeLimit:                KindQuotaExceeded,
		imap.ResponseCodeUnavailable:          KindFolderUnavailable,
		imap.ResponseCodeNoPerm:               KindFolderUnavailable,
		"authenticationfailed":                KindAuthFailed, // codes are case-insensitive
		imap.ResponseCodeServerBug:            "",
	}
	for code, want := range cases {
		c, kind := kindOf(t, no(code, "whatever"))
		if c != CodeUpstream || kind != want {
			t.Errorf("%s: code %d kind %q, want %q", code, c, kind, want)
		}
		wantCode := want
		if want == "" {
			wantCode = "UPSTREAM_ERROR"
		}
		if got := ErrorCode(no(code, "whatever")); got != wantCode {
			t.Errorf("ErrorCode(%s) = %s, want %s", code, got, wantCode)
		}
	}
}

func TestUpstreamKindFromSentinels(t *testing.T) {
	if _, kind := kindOf(t, imapx.ErrAuth); kind != KindAuthFailed {
		t.Errorf("ErrAuth kind %q", kind)
	}
	if got := errAuthFailed(); got.Kind != KindAuthFailed || got.Code != CodeUpstream {
		t.Errorf("errAuthFailed %+v", got)
	}
	for _, e := range []error{imapx.ErrLoginRefused, imapx.ErrLoginDeferred} {
		if _, kind := kindOf(t, e); kind != KindLoginRefused {
			t.Errorf("%v kind %q", e, kind)
		}
	}
	if c, kind := kindOf(t, context.DeadlineExceeded); c != CodeTimeout || kind != "" {
		t.Errorf("deadline: code %d kind %q", c, kind)
	}
	if got := ErrorCode(context.DeadlineExceeded); got != "TIMEOUT" {
		t.Errorf("ErrorCode(deadline) = %s", got)
	}
	// Genuine parse failures are not status responses.
	if _, kind := kindOf(t, errors.New("imapwire: expected atom")); kind != KindProtocol {
		t.Errorf("parse failure kind %q", kind)
	}
}

func TestUpstreamMessageStaysRedacted(t *testing.T) {
	err := upstream(imapx.Creds{User: "bob", Pass: "pw-secret"}, no(imap.ResponseCodeNonExistent, "no folder pw-secret for bob"))
	if m := err.Error(); strings.Contains(m, "pw-secret") || strings.Contains(m, "bob") {
		t.Fatalf("message leaks credentials: %q", m)
	}
}
