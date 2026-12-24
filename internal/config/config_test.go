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
	settingsFile := filepath.Join(dir, "grant-settings.json")
	if err := os.WriteFile(settingsFile, []byte(`{"hosts":["web"],"max_minutes":60}`), 0o644); err != nil {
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

func TestLoadRefusesABadPendingWindow(t *testing.T) {
	t.Setenv("HEADPIT_API_KEY_FILE", "/tmp/some-key")
	t.Setenv("HEADPIT_PENDING_WINDOW", "fifteen minutes")
	if _, err := Load(""); err == nil || !strings.Contains(err.Error(), "HEADPIT_PENDING_WINDOW") {
		t.Fatalf("expected an error naming HEADPIT_PENDING_WINDOW, got %v", err)
	}
}

func TestListenerTrust(t *testing.T) {
	for _, tc := range []struct {
		name    string
		listen  string
		devUser string
		proxies []string
		wantErr string
	}{
		{name: "loopback", listen: "127.0.0.1:3380"},
		{name: "loopback v6 with dev user", listen: "[::1]:3380", devUser: "anna"},
		{name: "unix socket", listen: "unix:/run/headpit/headpit.sock"},
		{name: "systemd socket", listen: ListenSystemd},
		{name: "all interfaces without proxies", listen: "0.0.0.0:3380", wantErr: "trusted_proxies"},
		{name: "all interfaces with proxies", listen: ":3380", proxies: []string{"172.16.0.0/12", "10.0.0.5"}},
		{name: "dev user beyond loopback", listen: ":3380", proxies: []string{"10.0.0.5"}, devUser: "anna",
			wantErr: "dev_user"},
		{name: "dev user on a socket", listen: ListenSystemd, devUser: "anna", wantErr: "dev_user"},
		{name: "bad proxy", listen: "127.0.0.1:3380", proxies: []string{"nginx"}, wantErr: "trusted_proxies"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			cfg.Listen = tc.listen
			cfg.Auth.DevUser = tc.devUser
			cfg.Auth.TrustedProxies = tc.proxies
			cfg.Headscale.APIKeyFile = "/tmp/some-key"
			err := cfg.Validate()
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("Validate: %v", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Fatalf("Validate = %v, want an error about %s", err, tc.wantErr)
			}
		})
	}

	cfg := Default()
	cfg.Auth.TrustedProxies = []string{"10.0.0.5", "172.16.0.0/12"}
	nets, err := cfg.TrustedNets()
	if err != nil || len(nets) != 2 || nets[0].String() != "10.0.0.5/32" || nets[1].String() != "172.16.0.0/12" {
		t.Fatalf("TrustedNets = %v, %v", nets, err)
	}
}

func TestRequiredGroupsFromEnv(t *testing.T) {
	t.Setenv("HEADPIT_API_KEY_FILE", "/tmp/some-key")
	t.Setenv("HEADPIT_REQUIRED_GROUPS", "admins, maintainers")
	cfg, err := Load("")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cfg.Auth.RequiredGroups) != 2 || cfg.Auth.RequiredGroups[1] != "maintainers" || cfg.Auth.GroupsHeader != "Remote-Groups" {
		t.Errorf("auth = %+v", cfg.Auth)
	}
	cfg.Auth.RequiredGroups = []string{" "}
	if err := cfg.Validate(); err == nil {
		t.Error("an empty group name must be refused")
	}
}

func TestSignOutURL(t *testing.T) {
	t.Setenv("HEADPIT_API_KEY_FILE", "/tmp/some-key")
	t.Setenv("SIGN_OUT_URL", "https://auth.example.org/logout")
	cfg, err := Load("")
	if err != nil || cfg.SignOutURL != "https://auth.example.org/logout" {
		t.Fatalf("SIGN_OUT_URL: %q, %v", cfg.SignOutURL, err)
	}
	if cfg.Auth.NameHeader != "Remote-Name" {
		t.Errorf("NameHeader = %q, want Remote-Name", cfg.Auth.NameHeader)
	}
	t.Setenv("HEADPIT_NAME_HEADER", "X-Display-Name")
	if cfg, err = Load(""); err != nil || cfg.Auth.NameHeader != "X-Display-Name" {
		t.Errorf("HEADPIT_NAME_HEADER: %q, %v", cfg.Auth.NameHeader, err)
	}
	t.Setenv("HEADPIT_SIGN_OUT_URL", "/logout")
	if cfg, err = Load(""); err != nil || cfg.SignOutURL != "/logout" {
		t.Fatalf("HEADPIT_SIGN_OUT_URL over SIGN_OUT_URL: %q, %v", cfg.SignOutURL, err)
	}
	for _, bad := range []string{"javascript:alert(1)", "//evil.example.org/", "auth.example.org/logout", "https:///logout", "/log out"} {
		t.Setenv("HEADPIT_SIGN_OUT_URL", bad)
		if _, err := Load(""); err == nil || !strings.Contains(err.Error(), "sign_out_url") {
			t.Errorf("sign_out_url %q accepted (%v)", bad, err)
		}
	}
}
