package engine

import (
	"context"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestClipShortValidUnchanged(t *testing.T) {
	s, cut := clip("héllo", 100)
	if s != "héllo" || cut {
		t.Fatalf("got %q cut=%v", s, cut)
	}
}

func TestClipSplitRuneAtMax(t *testing.T) {
	// "é" is 2 bytes; max lands in the middle of it.
	s, cut := clip("abé", 3)
	if s != "ab" || !cut {
		t.Fatalf("got %q cut=%v", s, cut)
	}
	// 4-byte rune split after 1..3 bytes.
	for max := int64(1); max <= 3; max++ {
		s, cut := clip("a😀", 1+max)
		if s != "a" || !cut {
			t.Fatalf("max=%d got %q cut=%v", 1+max, s, cut)
		}
	}
	s, cut = clip("a😀b", 5)
	if s != "a😀" || !cut {
		t.Fatalf("got %q cut=%v", s, cut)
	}
}

func TestClipKeepsTextAfterInvalidByte(t *testing.T) {
	s, cut := clip("ab\xffcd", 100)
	if s != "ab\uFFFDcd" || cut {
		t.Fatalf("got %q cut=%v", s, cut)
	}
	s, cut = clip("ab\xffcdefgh", 6)
	if !cut || !utf8.ValidString(s) || len(s) > 6 || !strings.HasPrefix(s, "ab\uFFFDc") {
		t.Fatalf("got %q cut=%v", s, cut)
	}
}

func TestClipNeverExceedsMaxWithManyInvalidBytes(t *testing.T) {
	in := strings.Repeat("\xffa", 1000)
	for _, max := range []int64{1, 2, 3, 4, 5, 7, 100, 1500} {
		s, _ := clip(in, max)
		if int64(len(s)) > max || !utf8.ValidString(s) {
			t.Fatalf("max=%d len=%d valid=%v", max, len(s), utf8.ValidString(s))
		}
	}
}

func TestClipLargeInputWithInvalidByteIsFast(t *testing.T) {
	const max = 1 << 20
	b := []byte(strings.Repeat("x", 2*max))
	b[max/2] = 0xff
	start := time.Now()
	s, cut := clip(string(b), max)
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("took %v", d)
	}
	if !cut || len(s) > max || !utf8.ValidString(s) {
		t.Fatalf("len=%d cut=%v", len(s), cut)
	}
	if !strings.HasSuffix(s, "x") || len(s) < max-3 {
		t.Fatalf("text after invalid byte lost: len=%d", len(s))
	}
}

func TestParseBodyStopsOnCancelledContext(t *testing.T) {
	raw := []byte("Content-Type: text/plain\r\n\r\nhello\r\n")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if b := parseBody(ctx, raw, 1024); b.Text != "" {
		t.Fatalf("expected no parts parsed, got %q", b.Text)
	}
	if b := parseBody(context.Background(), raw, 1024); !strings.HasPrefix(b.Text, "hello") {
		t.Fatalf("got %q", b.Text)
	}
}
