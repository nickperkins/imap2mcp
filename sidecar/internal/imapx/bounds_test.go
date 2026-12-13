package imapx

import (
	"errors"
	"runtime"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"
)

func TestCapStringCutsOnARuneBoundary(t *testing.T) {
	if got := capString("short", 10); got != "short" {
		t.Fatalf("short string changed: %q", got)
	}
	// "é" is two bytes: a cut at an odd offset must back off to the boundary.
	s := strings.Repeat("é", 100)
	for max := 1; max < 20; max++ {
		got := capString(s, max)
		if !utf8.ValidString(got) || len(got) > max || len(got) < max-1 {
			t.Fatalf("max %d: %d bytes, valid=%v", max, len(got), utf8.ValidString(got))
		}
	}
	// four-byte runes
	if got := capString(strings.Repeat("🙂", 10), 6); got != "🙂" {
		t.Fatalf("got %q", got)
	}
}

func TestHeaderOfCapsEnvelopeFields(t *testing.T) {
	long := strings.Repeat("<&é", 100_000)
	var from []imap.Address
	for range 1000 {
		from = append(from, imap.Address{Name: long, Mailbox: strings.Repeat("a", 500), Host: "example.org"})
	}
	m := &imapclient.FetchMessageBuffer{
		UID: 7,
		Envelope: &imap.Envelope{
			Subject:   long,
			MessageID: long,
			From:      from,
			To:        from[:3],
			Cc:        from,
		},
	}
	h := headerOf(m)
	if len(h.Subject) > maxSubjectBytes || !utf8.ValidString(h.Subject) || h.Subject == "" {
		t.Fatalf("subject %d bytes", len(h.Subject))
	}
	if len(h.MessageID) > maxMessageIDBytes || !utf8.ValidString(h.MessageID) || !strings.HasPrefix(h.MessageID, "<") {
		t.Fatalf("message-id %d bytes", len(h.MessageID))
	}
	if len(h.From) != maxAddrsPerList || len(h.Cc) != maxAddrsPerList || len(h.To) != 3 {
		t.Fatalf("address counts from=%d to=%d cc=%d", len(h.From), len(h.To), len(h.Cc))
	}
	for _, a := range h.From {
		if len(a.Name) > maxAddrNameBytes || len(a.Address) > maxAddrBytes || !utf8.ValidString(a.Name) {
			t.Fatalf("address not capped: %d / %d bytes", len(a.Name), len(a.Address))
		}
	}
	// Normal values pass through untouched.
	ok := headerOf(&imapclient.FetchMessageBuffer{Envelope: &imap.Envelope{
		Subject: "Hello <world> & more", MessageID: "abc@example.test",
		From: []imap.Address{{Name: "Bob", Mailbox: "bob", Host: "example.org"}},
	}})
	if ok.Subject != "Hello <world> & more" || ok.MessageID != "<abc@example.test>" || ok.From[0].Address != "bob@example.org" || ok.From[0].Name != "Bob" {
		t.Fatalf("%+v", ok)
	}
}

func TestNumsOfRejectsHugeSetsWithoutAllocating(t *testing.T) {
	for name, set := range map[string]imap.UIDSet{
		"full range":       {{Start: 1, Stop: 4294967295}},
		"open ended":       {{Start: 5, Stop: 0}},
		"many small":       {{Start: 1, Stop: 600}, {Start: 1000, Stop: 1600}},
		"just above limit": {{Start: 1, Stop: 10 + searchSlack + 1}},
	} {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		got, err := numsOf(set, 10)
		runtime.ReadMemStats(&after)
		if !errors.Is(err, ErrBadUIDSet) || got != nil {
			t.Fatalf("%s: got %d uids, err %v", name, len(got), err)
		}
		if grown := after.TotalAlloc - before.TotalAlloc; grown > 1<<20 {
			t.Fatalf("%s: allocated %d bytes", name, grown)
		}
	}
	// The hard cap applies whatever the server claims about the folder.
	if _, err := numsOf(imap.UIDSet{{Start: 1, Stop: maxSearchUIDs + 1}}, 4294967295); !errors.Is(err, ErrBadUIDSet) {
		t.Fatalf("hard cap not enforced: %v", err)
	}
}

func TestNumsOfExpandsLegitimateSets(t *testing.T) {
	var set imap.UIDSet
	set.AddNum(9, 3, 4, 5)
	set.AddRange(20, 22)
	got, err := numsOf(set, 7)
	if err != nil {
		t.Fatal(err)
	}
	want := []uint32{3, 4, 5, 9, 20, 21, 22}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v want %v", got, want)
		}
	}
	if got, err := numsOf(nil, 0); got != nil || err != nil {
		t.Fatalf("empty result: %v %v", got, err)
	}
}
