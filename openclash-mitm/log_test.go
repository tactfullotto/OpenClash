package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestParseOpenWRTTZ(t *testing.T) {
	cases := []struct {
		in      string
		wantSec int
	}{
		{"CST-8", 8 * 3600},
		{"HKT-8", 8 * 3600},
		{"EST5", -5 * 3600},
		{"UTC", 0},
	}
	for _, tc := range cases {
		loc := parseOpenWRTTZ(tc.in)
		if tc.in == "UTC" {
			if loc != nil {
				t.Fatalf("UTC => nil, got %v", loc)
			}
			continue
		}
		if loc == nil {
			t.Fatalf("%q => nil", tc.in)
		}
		_, off := time.Now().In(loc).Zone()
		if off != tc.wantSec {
			t.Fatalf("%q offset=%d want %d", tc.in, off, tc.wantSec)
		}
	}
}

func TestCappedFileExternalTruncation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mitm.log")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	// Pretend we previously wrote almost up to maxLogSize, then an external
	// process (e.g. LuCI Clear Log) truncated the file and wrote a short line.
	cf := &cappedFile{f: f, size: maxLogSize - 4}
	if err := os.WriteFile(path, []byte("kept\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := cf.Write([]byte("after-clear\n")); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want := "kept\nafter-clear\n"
	if string(got) != want {
		t.Fatalf("after external truncation got %q, want %q", got, want)
	}
	if cf.size != int64(len(want)) {
		t.Fatalf("cf.size = %d, want %d", cf.size, len(want))
	}

	// Now verify real cap enforcement still truncates when the file itself is >= maxLogSize.
	big := bytes.Repeat([]byte("x"), maxLogSize-2)
	if err := os.WriteFile(path, big, 0o644); err != nil {
		t.Fatal(err)
	}
	cf.size = int64(len(big))
	if _, err := cf.Write([]byte("fresh\n")); err != nil {
		t.Fatal(err)
	}
	got, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "fresh\n" {
		t.Fatalf("after cap truncation got %d bytes (%q), want %q", len(got), got[:min(len(got), 20)], "fresh\n")
	}
}
