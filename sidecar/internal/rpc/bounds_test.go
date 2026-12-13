package rpc_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/imap2mcp/sidecar/internal/rpc"
	"github.com/imap2mcp/sidecar/internal/testimap"
)

// send writes one request line without waiting for the answer.
func (c *rpcClient) send(method string, params map[string]any) int {
	params["auth"] = secret
	c.id++
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": c.id, "method": method, "params": params})
	c.c.Write(append(b, '\n'))
	return c.id
}

// readLine returns the next raw response line.
func (c *rpcClient) readLine(t *testing.T) []byte {
	t.Helper()
	_ = c.c.SetReadDeadline(time.Now().Add(20 * time.Second))
	line, err := c.r.ReadBytes('\n')
	if err != nil {
		t.Fatal(err)
	}
	return line
}

func seedHostile(h *harness, n int) {
	subject := strings.Repeat("<&>", 40) // 120 bytes that HTML escaping would grow sixfold
	for i := 1; i <= n; i++ {
		h.srv.Append("INBOX", testimap.Msg(i, subject, "Bob <bob@example.org>", "alice@example.test", 100))
	}
}

func TestResponsesAreNotHTMLEscaped(t *testing.T) {
	h := newHarness(t, 0)
	seedHostile(h, 2)
	c := h.dial()
	if r := h.open(c, "m1"); r.Error != nil {
		t.Fatalf("%+v", r.Error)
	}
	id := c.send("list", map[string]any{"mailboxId": "m1", "folder": "INBOX", "limit": 5})
	line := string(c.readLine(t))
	if !strings.Contains(line, strings.Repeat("<&>", 40)) || strings.Contains(line, `\u003c`) || strings.Contains(line, `\u0026`) {
		t.Fatalf("subject is escaped on the wire (request %d): %.300s", id, line)
	}
}

func TestOversizedResponseFailsOnlyItsRequest(t *testing.T) {
	const budget = 16 << 10
	h := newHarnessMax(t, 0, budget)
	seedHostile(h, 60) // 60 headers of ~400 bytes do not fit 16 KiB; 3 do
	c := h.dial()
	if r := h.open(c, "m1"); r.Error != nil {
		t.Fatalf("%+v", r.Error)
	}
	if r := c.call("sync", map[string]any{"mailboxId": "m1", "folder": "INBOX"}); r.Error != nil {
		t.Fatalf("%+v", r.Error)
	}

	// Pipeline three requests on the one connection: the big one must fail
	// alone while the others, sent before and after it, are answered.
	small1 := c.send("list", map[string]any{"mailboxId": "m1", "folder": "INBOX", "limit": 3})
	big := c.send("list", map[string]any{"mailboxId": "m1", "folder": "INBOX", "limit": 60})
	small2 := c.send("ping", map[string]any{})
	got := map[int]resp{}
	for range 3 {
		line := c.readLine(t)
		if len(line) > budget {
			t.Fatalf("a response line of %d bytes exceeds the %d byte budget", len(line), budget)
		}
		var r resp
		if err := json.Unmarshal(line, &r); err != nil {
			t.Fatalf("%v: %.200s", err, line)
		}
		got[r.ID] = r
	}
	if r := got[big]; r.Error == nil || r.Error.Code != rpc.CodeResponseTooLarge || r.Result != nil {
		t.Fatalf("oversized request: %+v", r)
	}
	for _, id := range []int{small1, small2} {
		if r := got[id]; r.Error != nil || len(r.Result) == 0 {
			t.Fatalf("request %d failed alongside the oversized one: %+v", id, r)
		}
	}
	// the connection is still in use afterwards
	if r := c.call("ping", nil); r.Error != nil {
		t.Fatalf("%+v", r)
	}
}
