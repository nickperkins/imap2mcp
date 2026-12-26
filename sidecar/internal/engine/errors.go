// Package engine holds the header cache, the sync state machine and the
// search logic. It never stores message bodies.
package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/emersion/go-imap/v2"
	"github.com/imap2mcp/sidecar/internal/imapx"
)

// JSON-RPC error codes from docs/DESIGN_V1.md.
const (
	CodeAuth           = -32001
	CodeUnknownMailbox = -32002
	CodeStaleRef       = -32010
	CodeUpstream       = -32020
	CodeTimeout        = -32030
	CodeInvalidParams  = -32602
)

// Kinds classify an upstream failure (code -32020, or -32030 for TIMEOUT) and
// travel in the RPC error's data.kind. They are decided from the response type,
// the response code and the sentinel errors only, never from the server's free
// text: that text echoes client-supplied names (a folder called "login failed")
// and must not steer the Node layer's classification. Keep in sync with
// server/core/sidecar/errors.ts.
const (
	KindAuthFailed        = "AUTH_FAILED"
	KindLoginRefused      = "LOGIN_REFUSED"
	KindNotFound          = "NOT_FOUND"
	KindQuotaExceeded     = "QUOTA_EXCEEDED"
	KindFolderUnavailable = "FOLDER_UNAVAILABLE"
	KindProtocol          = "PROTOCOL_ERROR"
	KindTimeout           = "TIMEOUT"
	KindUpstream          = "UPSTREAM_ERROR" // unclassified; ErrorCode only, never sent as data.kind
)

// Error is a coded error whose message is already free of credentials. Kind is
// empty when the failure has no specific class.
type Error struct {
	Code int
	Msg  string
	Kind string
}

func (e *Error) Error() string { return e.Msg }

func errf(code int, format string, a ...any) *Error {
	return &Error{Code: code, Msg: fmt.Sprintf(format, a...)}
}

func errAuthFailed() *Error {
	return &Error{Code: CodeUpstream, Msg: "upstream authentication failed", Kind: KindAuthFailed}
}
func errUnknownMailbox() *Error  { return errf(CodeUnknownMailbox, "unknown mailbox") }
func errStale(msg string) *Error { return errf(CodeStaleRef, "STALE_REFERENCE: %s", msg) }

// upstream converts an arbitrary upstream error into a redacted *Error.
func upstream(cr imapx.Creds, err error) error {
	if err == nil {
		return nil
	}
	var ee *Error
	if errors.As(err, &ee) {
		return ee
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return errf(CodeTimeout, "upstream request timed out")
	}
	if errors.Is(err, context.Canceled) {
		return errf(CodeUpstream, "request cancelled")
	}
	if errors.Is(err, imapx.ErrAuth) {
		return errAuthFailed()
	}
	if errors.Is(err, imapx.ErrLoginRefused) || errors.Is(err, imapx.ErrLoginDeferred) {
		return &Error{Code: CodeUpstream, Msg: err.Error(), Kind: KindLoginRefused} // wording and code are safe by construction
	}
	if isTimeout(err) {
		return errf(CodeTimeout, "upstream request timed out")
	}
	kind := errorKind(err)
	if kind == KindProtocol {
		return &Error{Code: CodeUpstream, Msg: "PROTOCOL_ERROR: malformed reply from the mail server", Kind: kind}
	}
	// The redacted server text is for the sidecar's log and the operator; it never decides the kind.
	return &Error{Code: CodeUpstream, Msg: "upstream error: " + cr.Redact(err.Error()), Kind: kind}
}

// codeKind maps an IMAP response code (RFC 5530 and friends) to a kind. Unlisted
// codes (SERVERBUG, CANNOT, ...) have no specific kind.
func codeKind(c imap.ResponseCode) string {
	switch imap.ResponseCode(strings.ToUpper(string(c))) {
	case imap.ResponseCodeAuthenticationFailed, imap.ResponseCodeAuthorizationFailed:
		return KindAuthFailed
	case imap.ResponseCodeNonExistent, imap.ResponseCodeTryCreate:
		return KindNotFound
	case imap.ResponseCodeOverQuota, imap.ResponseCodeLimit:
		return KindQuotaExceeded
	case imap.ResponseCodeUnavailable, imap.ResponseCodeNoPerm, "ACCESSDENIED":
		return KindFolderUnavailable
	}
	return ""
}

// errorKind classifies err structurally: sentinel errors, the context/net
// errors, and for a status response from the server (*imap.Error) its response
// code. It returns "" when nothing specific applies.
func errorKind(err error) string {
	var ee *Error
	var ie *imap.Error
	switch {
	case err == nil:
		return ""
	case errors.As(err, &ee):
		if ee.Code == CodeTimeout {
			return KindTimeout
		}
		return ee.Kind
	case errors.Is(err, imapx.ErrAuth):
		return KindAuthFailed
	case errors.Is(err, imapx.ErrLoginRefused), errors.Is(err, imapx.ErrLoginDeferred):
		return KindLoginRefused
	case errors.Is(err, context.DeadlineExceeded) || isTimeout(err):
		return KindTimeout
	case errors.As(err, &ie):
		// A server status response is never a parse failure, whatever text it carries.
		return codeKind(ie.Code)
	case isProtocol(err):
		return KindProtocol
	}
	return ""
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// isProtocol recognises parse failures of the IMAP client library (malformed or
// unexpected server data) and absurd replies the client rejects itself. The
// connection is already closed when they occur.
func isProtocol(err error) bool {
	if errors.Is(err, imapx.ErrBadUIDSet) {
		return true
	}
	m := err.Error()
	for _, p := range []string{"in response", "in continue-req", "imapwire:", "unmatched continuation", "unknown tag", "panic reading response", "got error before greeting"} {
		if strings.Contains(m, p) {
			return true
		}
	}
	return false
}

// ErrorCode maps an error to the stable code string used by the status RPC
// and by the Node error taxonomy: the error's kind, or UPSTREAM_ERROR.
func ErrorCode(err error) string {
	if err == nil {
		return ""
	}
	if k := errorKind(err); k != "" {
		return k
	}
	return KindUpstream
}
