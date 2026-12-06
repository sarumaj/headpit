// SPDX-License-Identifier: GPL-3.0-or-later

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadYAMLAndCredentials(t *testing.T) {
	dir := t.TempDir()
	credDir := filepath.Join(dir, "creds")
	if err := os.MkdirAll(credDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(credDir, "api_key"), []byte("hskey-api-abc-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	settingsFile := filepath.Join(dir, "policy-settings.json")
	if err := os.WriteFile(settingsFile, []byte(`{"hosts":["photos"],"max_minutes":60}`), 0o644); err != nil {
		t.Fatal(err)
	}
	cfgFile := filepath.Join(dir, "headpit.yml")
	yamlText := `
listen: 127.0.0.1:3390
base_path: /admin/
public_url: https://mesh.example.org/
headscale:
  url: http://127.0.0.1:8380/
  api_key_file: api_key
  timeout: 5s
ssh:
  pending_file: /run/headscale-pending/pending.log
  pending_window: 20m
grants:
  dir: ` + filepath.Join(dir, "grants") + `
  settings_file: ` + settingsFile + `
`
	if err := os.WriteFile(cfgFile, []byte(yamlText), 0o644); err != nil {
		t.Fatal(err)
	}

	t.Setenv("CREDENTIALS_DIRECTORY", credDir)
	cfg, err := Load(cfgFile)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.BasePath != "/admin" {
		t.Errorf("BasePath = %q, want /admin", cfg.BasePath)
	}
	if cfg.PublicURL != "https://mesh.example.org" {
		t.Errorf("PublicURL = %q", cfg.PublicURL)
	}
	if cfg.Headscale.APIKeyFile != filepath.Join(credDir, "api_key") {
		t.Errorf("APIKeyFile = %q, want resolved credential path", cfg.Headscale.APIKeyFile)
	}
	if cfg.SSH.PendingWindow != 20*time.Minute {
		t.Errorf("PendingWindow = %v, want 20m", cfg.SSH.PendingWindow)
	}
	if !cfg.GrantsEnabled() || !cfg.PendingEnabled() {
		t.Errorf("expected grants and pending enabled")
	}
	if err := cfg.CheckFiles(); err != nil {
		t.Errorf("CheckFiles failed: %v", err)
	}
}

func TestLoadRejectsUnknownField(t *testing.T) {
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "bad.yml")
	if err := os.WriteFile(cfgFile, []byte("headscale:\n  api_key_file: /tmp/k\nunknown_field: 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := Load(cfgFile)
	if err == nil || !strings.Contains(err.Error(), "unknown_field") {
		t.Fatalf("expected unknown field error, got %v", err)
	}
}

func TestLoadEnvOverridesAndValidation(t *testing.T) {
	t.Setenv("HEADPIT_API_KEY_FILE", "/tmp/some-key")
	t.Setenv("HEADPIT_BASE_PATH", "")
	t.Setenv("HEADPIT_HEADSCALE_URL", "http://127.0.0.1:8080")
	cfg, err := Load("")
	if err != nil {
		t.Fatalf("Load from env failed: %v", err)
	}
	if cfg.BasePath != "" {
		t.Errorf("BasePath = %q, want empty", cfg.BasePath)
	}

	cfg.Grants.Dir = "/tmp/grants"
	if err := cfg.Validate(); err == nil {
		t.Error("expected error when grants.dir set without grants.settings_file")
	}
}
