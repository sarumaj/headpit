// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func TestCLI(t *testing.T) {
	if rc := run([]string{"version"}); rc != 0 {
		t.Fatalf("version rc = %d, want 0", rc)
	}
	if rc := run([]string{"--version"}); rc != 0 {
		t.Fatalf("--version rc = %d, want 0", rc)
	}
	if rc := run([]string{"unknown"}); rc != 2 {
		t.Fatalf("unknown rc = %d, want 2", rc)
	}

	dir := t.TempDir()
	key := filepath.Join(dir, "api_key")
	_ = os.WriteFile(key, []byte("hskey-api-test\n"), 0o600)
	cfg := filepath.Join(dir, "headpit.yml")
	_ = os.WriteFile(cfg, []byte("headscale:\n  url: http://127.0.0.1:8380\n  api_key_file: "+key+"\n"), 0o644)

	if rc := run([]string{"check", "-config", cfg}); rc != 0 {
		t.Fatalf("check valid config rc = %d, want 0", rc)
	}
	if rc := run([]string{"check", "-config", filepath.Join(dir, "missing.yml")}); rc != 1 {
		t.Fatalf("check missing config rc = %d, want 1", rc)
	}
}

func TestSystemdListener(t *testing.T) {
	t.Setenv("LISTEN_PID", "1")
	t.Setenv("LISTEN_FDS", "1")
	if _, err := systemdListener(firstListenFD); err == nil {
		t.Fatal("a socket meant for another process must be refused")
	}

	orig, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = orig.Close() }()
	file, err := orig.(*net.TCPListener).File()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	t.Setenv("LISTEN_PID", strconv.Itoa(os.Getpid()))
	t.Setenv("LISTEN_FDS", "1")
	ln, err := systemdListener(file.Fd())
	if err != nil {
		t.Fatalf("systemdListener: %v", err)
	}
	defer func() { _ = ln.Close() }()
	if ln.Addr().String() != orig.Addr().String() {
		t.Errorf("listener on %s, want %s", ln.Addr(), orig.Addr())
	}
	if _, set := os.LookupEnv("LISTEN_FDS"); set {
		t.Error("LISTEN_FDS must not reach headpit's children")
	}
}
