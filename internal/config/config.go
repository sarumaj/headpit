// SPDX-License-Identifier: GPL-3.0-or-later

// Package config loads and validates headpit's YAML configuration and environment overrides.
package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Config holds the runtime configuration for headpit.
type Config struct {
	Listen    string          `yaml:"listen"`
	BasePath  string          `yaml:"base_path"`
	PublicURL string          `yaml:"public_url"`
	Auth      AuthConfig      `yaml:"auth"`
	Headscale HeadscaleConfig `yaml:"headscale"`
	SSH       SSHConfig       `yaml:"ssh"`
	Grants    GrantsConfig    `yaml:"grants"`
}

// AuthConfig controls reverse-proxy authentication.
type AuthConfig struct {
	UserHeader string `yaml:"user_header"`
	DevUser    string `yaml:"dev_user"`
}

// HeadscaleConfig holds connection and read-only file settings for Headscale.
type HeadscaleConfig struct {
	URL        string        `yaml:"url"`
	APIKeyFile string        `yaml:"api_key_file"`
	ConfigFile string        `yaml:"config_file"`
	PolicyFile string        `yaml:"policy_file"`
	Timeout    time.Duration `yaml:"timeout"`
}

// SSHConfig controls parsing of Headscale's pending Tailscale SSH check log lines.
type SSHConfig struct {
	PendingFile   string        `yaml:"pending_file"`
	PendingWindow time.Duration `yaml:"pending_window"`
}

// GrantsConfig controls temporary root grants compatible with headscale-policy.
type GrantsConfig struct {
	Dir          string `yaml:"dir"`
	SettingsFile string `yaml:"settings_file"`
}

// Default returns a Config populated with sensible defaults.
func Default() Config {
	return Config{
		Listen:   "127.0.0.1:3380",
		BasePath: "/admin",
		Auth: AuthConfig{
			UserHeader: "Remote-User",
		},
		Headscale: HeadscaleConfig{
			URL:     "http://127.0.0.1:8380",
			Timeout: 10 * time.Second,
		},
		SSH: SSHConfig{
			PendingWindow: 15 * time.Minute,
		},
	}
}

// Load reads configuration from a YAML file (when path is non-empty), applies environment
// overrides, resolves systemd LoadCredential paths, and validates the result.
func Load(path string) (Config, error) {
	cfg := Default()
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return Config{}, fmt.Errorf("read config %s: %w", path, err)
		}
		dec := yaml.NewDecoder(strings.NewReader(string(data)))
		dec.KnownFields(true)
		if err := dec.Decode(&cfg); err != nil {
			return Config{}, fmt.Errorf("parse config %s: %w", path, err)
		}
	}
	applyEnv(&cfg)
	cfg.normalize()
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func applyEnv(cfg *Config) {
	setStr := func(env string, dst *string) {
		if v, ok := os.LookupEnv(env); ok && v != "" {
			*dst = v
		}
	}
	setStr("HEADPIT_LISTEN", &cfg.Listen)
	if v, ok := os.LookupEnv("HEADPIT_BASE_PATH"); ok {
		cfg.BasePath = v
	}
	setStr("HEADPIT_PUBLIC_URL", &cfg.PublicURL)
	setStr("HEADPIT_USER_HEADER", &cfg.Auth.UserHeader)
	setStr("HEADPIT_DEV_USER", &cfg.Auth.DevUser)
	setStr("HEADPIT_HEADSCALE_URL", &cfg.Headscale.URL)
	setStr("HEADPIT_API_KEY_FILE", &cfg.Headscale.APIKeyFile)
	setStr("HEADPIT_HEADSCALE_CONFIG_FILE", &cfg.Headscale.ConfigFile)
	setStr("HEADPIT_HEADSCALE_POLICY_FILE", &cfg.Headscale.PolicyFile)
	setStr("HEADPIT_PENDING_FILE", &cfg.SSH.PendingFile)
	setStr("HEADPIT_GRANTS_DIR", &cfg.Grants.Dir)
	setStr("HEADPIT_GRANTS_SETTINGS_FILE", &cfg.Grants.SettingsFile)
	if v := os.Getenv("HEADPIT_PENDING_WINDOW"); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			cfg.SSH.PendingWindow = d
		}
	}
}

func (c *Config) normalize() {
	c.BasePath = strings.TrimRight(c.BasePath, "/")
	c.PublicURL = strings.TrimRight(c.PublicURL, "/")
	c.Headscale.URL = strings.TrimRight(c.Headscale.URL, "/")
	if c.Headscale.Timeout <= 0 {
		c.Headscale.Timeout = 10 * time.Second
	}
	if c.SSH.PendingWindow <= 0 {
		c.SSH.PendingWindow = 15 * time.Minute
	}
	if c.Auth.UserHeader == "" {
		c.Auth.UserHeader = "Remote-User"
	}
	// Resolve relative APIKeyFile against systemd's CREDENTIALS_DIRECTORY when set.
	if c.Headscale.APIKeyFile != "" && !filepath.IsAbs(c.Headscale.APIKeyFile) {
		if credDir := os.Getenv("CREDENTIALS_DIRECTORY"); credDir != "" {
			c.Headscale.APIKeyFile = filepath.Join(credDir, c.Headscale.APIKeyFile)
		}
	}
}

// Validate checks that all required settings are well-formed.
func (c Config) Validate() error {
	var errs []error
	if strings.TrimSpace(c.Listen) == "" {
		errs = append(errs, errors.New("listen must not be empty"))
	}
	if c.BasePath != "" && !strings.HasPrefix(c.BasePath, "/") {
		errs = append(errs, fmt.Errorf("base_path %q must start with / or be empty", c.BasePath))
	}
	if c.PublicURL != "" {
		u, err := url.Parse(c.PublicURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			errs = append(errs, fmt.Errorf("public_url %q must be a valid http(s) origin", c.PublicURL))
		}
	}
	u, err := url.Parse(c.Headscale.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		errs = append(errs, fmt.Errorf("headscale.url %q must be a valid http(s) URL", c.Headscale.URL))
	}
	if c.Headscale.APIKeyFile == "" {
		errs = append(errs, errors.New("headscale.api_key_file must be set"))
	}
	if (c.Grants.Dir == "") != (c.Grants.SettingsFile == "") {
		errs = append(errs, errors.New("grants.dir and grants.settings_file must both be set or both empty"))
	}
	return errors.Join(errs...)
}

// CheckFiles verifies that configured required files exist and are readable (used by `headpit check`).
func (c Config) CheckFiles() error {
	var errs []error
	if data, err := os.ReadFile(c.Headscale.APIKeyFile); err != nil {
		errs = append(errs, fmt.Errorf("headscale.api_key_file %s: %w", c.Headscale.APIKeyFile, err))
	} else if strings.TrimSpace(string(data)) == "" {
		errs = append(errs, fmt.Errorf("headscale.api_key_file %s is empty", c.Headscale.APIKeyFile))
	}
	if c.Headscale.ConfigFile != "" {
		if _, err := os.Stat(c.Headscale.ConfigFile); err != nil {
			errs = append(errs, fmt.Errorf("headscale.config_file %s: %w", c.Headscale.ConfigFile, err))
		}
	}
	if c.Grants.SettingsFile != "" {
		if _, err := os.Stat(c.Grants.SettingsFile); err != nil {
			errs = append(errs, fmt.Errorf("grants.settings_file %s: %w", c.Grants.SettingsFile, err))
		}
	}
	return errors.Join(errs...)
}

// GrantsEnabled reports whether temporary root grants are configured.
func (c Config) GrantsEnabled() bool {
	return c.Grants.Dir != "" && c.Grants.SettingsFile != ""
}

// PendingEnabled reports whether pending SSH log parsing is configured.
func (c Config) PendingEnabled() bool {
	return c.SSH.PendingFile != ""
}
