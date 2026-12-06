// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"os"
	"path/filepath"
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
