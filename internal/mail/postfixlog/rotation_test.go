package postfixlog

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func sentLine(queueID string) string {
	return fmt.Sprintf("Apr 18 12:00:01 host postfix/smtp[1]: %s: to=<u@example.com>, relay=mx.example.com[192.0.2.1]:25, delay=0.5, dsn=2.0.0, status=sent (250 ok)\n", queueID)
}

func appendTo(t *testing.T, path, s string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(s); err != nil {
		t.Fatal(err)
	}
}

// startTailer runs a Tailer on path and returns the queue ids it reports, once
// it has provably opened the file and skipped what was already in it.
func startTailer(t *testing.T, path string) <-chan string {
	t.Helper()
	old := rotateCheckInterval
	rotateCheckInterval = 20 * time.Millisecond
	got := make(chan string, 1000)
	tr := New(Options{Path: path, Handler: func(_ context.Context, ev Event) { got <- ev.QueueID }})
	tr.Start()
	t.Cleanup(func() { tr.Stop(); rotateCheckInterval = old })

	deadline := time.After(10 * time.Second)
	for {
		appendTo(t, path, sentLine("EEEEEE"))
		select {
		case id := <-got:
			if id != "EEEEEE" {
				t.Fatalf("history was replayed: got %s", id)
			}
			return got
		case <-time.After(300 * time.Millisecond):
		case <-deadline:
			t.Fatal("tailer never picked up a line")
		}
	}
}

func expect(t *testing.T, got <-chan string, want ...string) {
	t.Helper()
	for _, w := range want {
		for {
			select {
			case id := <-got:
				if id == "EEEEEE" { // leftover start-up probe
					continue
				}
				if id != w {
					t.Fatalf("got event %s, want %s", id, w)
				}
			case <-time.After(10 * time.Second):
				t.Fatalf("event %s was lost", w)
			}
			break
		}
	}
}

// `postfix logrotate` renames the log, and Postfix keeps writing to the renamed
// file until it reloads and opens a new one. No event on either side may be lost.
func TestTailer_NoEventLostAcrossRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mail.log")
	appendTo(t, path, sentLine("AAAAAA")) // history: must not be reported
	got := startTailer(t, path)

	appendTo(t, path, sentLine("BBBBB1"))
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond) // several checks with no file at the path
	appendTo(t, path+".1", sentLine("BBBBB2"))
	appendTo(t, path, sentLine("CCCCC1")) // written before the tailer reopens
	appendTo(t, path, sentLine("CCCCC2"))

	expect(t, got, "BBBBB1", "BBBBB2", "CCCCC1", "CCCCC2")
}

func TestTailer_TruncatedFileIsReadFromStart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mail.log")
	appendTo(t, path, sentLine("AAAAAA")+sentLine("AAAAAB"))
	got := startTailer(t, path)

	if err := os.WriteFile(path, []byte(sentLine("CCCCC1")), 0o600); err != nil {
		t.Fatal(err)
	}
	expect(t, got, "CCCCC1")
}

func TestTailer_LineWrittenInTwoParts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mail.log")
	got := startTailer(t, path)

	line := sentLine("DDDDD1")
	appendTo(t, path, line[:60])
	time.Sleep(600 * time.Millisecond) // past at least one EOF poll
	appendTo(t, path, line[60:])
	expect(t, got, "DDDDD1")
}
