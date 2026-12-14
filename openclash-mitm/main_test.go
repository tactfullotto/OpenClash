package main

import (
	"context"
	"flag"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vernesong/OpenClash/openclash-mitm/internal/stash"
)

func TestParseManifest(t *testing.T) {
	dir := t.TempDir()

	// Missing file is allowed and returns empty slices without error.
	files, hosts, err := parseManifest(filepath.Join(dir, "missing.manifest"))
	if err != nil || len(files) != 0 || len(hosts) != 0 {
		t.Fatalf("missing manifest = (%v, %v, %v), want empty nil err", files, hosts, err)
	}

	mpath := filepath.Join(dir, "openclash_mitm.manifest")
	content := "\n# comment line\n   # indented comment\noverride=/etc/openclash/mitm/a.stoverride\n" +
		"  override = /etc/openclash/mitm/b.stoverride  \n" +
		"host=*.example.com\n" +
		"host = api.test.local\n" +
		"malformed-line\n" +
		"unknown=ignored\n" +
		"override=\n" +
		"host=   \n"
	if err := os.WriteFile(mpath, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	files, hosts, err = parseManifest(mpath)
	if err != nil {
		t.Fatalf("parseManifest: %v", err)
	}
	wantFiles := []string{"/etc/openclash/mitm/a.stoverride", "/etc/openclash/mitm/b.stoverride"}
	wantHosts := []string{"*.example.com", "api.test.local"}
	if !reflect.DeepEqual(files, wantFiles) {
		t.Errorf("files = %v, want %v", files, wantFiles)
	}
	if !reflect.DeepEqual(hosts, wantHosts) {
		t.Errorf("hosts = %v, want %v", hosts, wantHosts)
	}
}

func TestOverrideFlagsManifestReload(t *testing.T) {
	dir := t.TempDir()
	staticOv := filepath.Join(dir, "static.stoverride")
	dynA := filepath.Join(dir, "dyn-a.stoverride")
	dynB := filepath.Join(dir, "dyn-b.stoverride")
	ovDir := filepath.Join(dir, "dir")
	if err := os.MkdirAll(ovDir, 0o755); err != nil {
		t.Fatal(err)
	}
	dirOv := filepath.Join(ovDir, "fromdir.stoverride")

	writeOv := func(path, name, host string) {
		t.Helper()
		body := "name: " + name + "\nhttp:\n  mitm:\n    - " + host + "\n"
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeOv(staticOv, "static", "static.test")
	writeOv(dynA, "dynA", "a.test")
	writeOv(dynB, "dynB", "b.test")
	writeOv(dirOv, "fromdir", "dir.test")

	manifestPath := filepath.Join(dir, "mitm.manifest")
	if err := os.WriteFile(manifestPath, []byte("override="+dynA+"\nhost=manifest-a.test\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	var ov overrideFlags
	ov.register(fs)
	if err := fs.Parse([]string{
		"--override", staticOv,
		"--override-dir", ovDir,
		"--hosts", "flag.test",
		"--manifest", manifestPath,
	}); err != nil {
		t.Fatal(err)
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	overrides, hosts := ov.load(log)
	gotHosts := stash.MITMHosts(overrides, hosts)
	want1 := []string{"static.test", "a.test", "dir.test", "flag.test", "manifest-a.test"}
	if !reflect.DeepEqual(gotHosts, want1) {
		t.Fatalf("initial hosts = %v, want %v", gotHosts, want1)
	}

	// Rewrite manifest (simulating SIGHUP hot-reload): drop dynA + manifest-a.test, add dynB + manifest-b.test.
	if err := os.WriteFile(manifestPath, []byte("# updated\noverride="+dynB+"\nhost=manifest-b.test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	overrides, hosts = ov.load(log)
	gotHosts = stash.MITMHosts(overrides, hosts)
	want2 := []string{"static.test", "b.test", "dir.test", "flag.test", "manifest-b.test"}
	if !reflect.DeepEqual(gotHosts, want2) {
		t.Fatalf("reloaded hosts = %v, want %v", gotHosts, want2)
	}
}

func TestHasSkippedScriptWarning(t *testing.T) {
	if hasSkippedScriptWarning([]stash.Warning{{Source: "o", Msg: "url-rewrite skipped: bad"}}) {
		t.Error("non-script warning matched")
	}
	if !hasSkippedScriptWarning([]stash.Warning{{Source: "o", Msg: `script "foo" skipped: dial tcp: connection refused`}}) {
		t.Error("script skipped warning not detected")
	}
}

func TestWaitUpstreamAndReload(t *testing.T) {
	// Reserve an ephemeral port, then close it so the first dial fails.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var reloads atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		waitUpstreamAndReload(ctx, addr, 25*time.Millisecond, 3*time.Second, func() {
			reloads.Add(1)
		}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}()

	time.Sleep(60 * time.Millisecond)
	ln2, err := net.Listen("tcp", addr)
	if err != nil {
		t.Skipf("could not rebind ephemeral port %s: %v", addr, err)
	}
	defer ln2.Close()
	go func() {
		for {
			c, err := ln2.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("waitUpstreamAndReload did not complete after upstream started listening")
	}
	if reloads.Load() != 1 {
		t.Errorf("reloads = %d, want 1", reloads.Load())
	}

	// Verify context cancellation aborts promptly without calling reload.
	ln3, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := ln3.Addr().String()
	_ = ln3.Close()

	ctx2, cancel2 := context.WithCancel(context.Background())
	var reloads2 atomic.Int32
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		waitUpstreamAndReload(ctx2, closedAddr, 200*time.Millisecond, 5*time.Second, func() {
			reloads2.Add(1)
		}, nil)
	}()
	time.Sleep(30 * time.Millisecond)
	cancel2()
	select {
	case <-done2:
	case <-time.After(time.Second):
		t.Fatal("waitUpstreamAndReload did not exit on ctx cancel")
	}
	if reloads2.Load() != 0 {
		t.Errorf("cancelled reloads = %d, want 0", reloads2.Load())
	}
}
