package engine

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/imap2mcp/sidecar/internal/imapx"
	"github.com/imap2mcp/sidecar/internal/testimap"
)

func newBoundsEngine(t *testing.T, srv *testimap.Server) *Engine {
	t.Helper()
	e := New(Options{
		TLS: func(sn string) *tls.Config {
			return &tls.Config{RootCAs: srv.CAPool, ServerName: sn, MinVersion: tls.VersionTLS12}
		},
		ReconcileEvery: time.Hour,
		AutoSyncEvery:  time.Hour,
		DisableWatch:   true,
	})
	t.Cleanup(e.Shutdown)
	cr := imapx.Creds{Host: "mail.example.test", IP: srv.IP, Port: srv.Port, ServerName: testimap.ServerName, User: testimap.User, Pass: testimap.Pass}
	if err := e.Open(context.Background(), "mb1", cr); err != nil {
		t.Fatal(err)
	}
	return e
}

func cachedFolders(e *Engine) int {
	mb, err := e.mailbox("mb1")
	if err != nil {
		return -1
	}
	mb.mu.RLock()
	defer mb.mu.RUnlock()
	return len(mb.folders)
}

// Folder names a caller invents must not accumulate in the cache.
func TestFailedFirstSyncDropsTheFolderEntry(t *testing.T) {
	srv := testimap.New(t)
	srv.Append("INBOX", testimap.Msg(1, "hello", "Bob <bob@example.org>", "alice@example.test", 100))
	e := newBoundsEngine(t, srv)
	ctx := context.Background()

	for i := range 20 {
		name := fmt.Sprintf("no.such.folder.%d", i)
		if _, err := e.Sync(ctx, "mb1", name, "auto"); err == nil {
			t.Fatalf("sync of %q should fail", name)
		}
		if _, err := e.List(ctx, "mb1", name, 10, 0); err == nil {
			t.Fatalf("list of %q should fail", name)
		}
	}
	if n := cachedFolders(e); n != 0 {
		t.Fatalf("%d entries left behind by failed syncs", n)
	}

	// A folder that syncs stays cached, and a later bad name does not evict it.
	if _, err := e.Sync(ctx, "mb1", "INBOX", "auto"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Sync(ctx, "mb1", "nope", "auto"); err == nil {
		t.Fatal("sync of an unknown folder should fail")
	}
	if n := cachedFolders(e); n != 1 {
		t.Fatalf("want only INBOX cached, have %d entries", n)
	}
	if p, err := e.List(ctx, "mb1", "INBOX", 10, 0); err != nil || len(p.Items) != 1 {
		t.Fatalf("INBOX list: %+v %v", p, err)
	}
}

// An absurd UID set from the server is a protocol error, like other malformed replies.
func TestOversizedUIDSetIsAProtocolError(t *testing.T) {
	err := upstream(imapx.Creds{}, fmt.Errorf("wrapped: %w", imapx.ErrBadUIDSet))
	var ee *Error
	if !errors.As(err, &ee) || ee.Code != CodeUpstream || ee.Msg != "PROTOCOL_ERROR: malformed reply from the mail server" {
		t.Fatalf("got %#v", err)
	}
	if got := ErrorCode(imapx.ErrBadUIDSet); got != "PROTOCOL_ERROR" {
		t.Fatalf("ErrorCode = %q", got)
	}
}
