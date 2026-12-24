// SPDX-License-Identifier: GPL-3.0-or-later

// Package config loads and validates headpit's YAML configuration and environment overrides.
package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"go.yaml.in/yaml/v4"
)

// Config holds the runtime configuration for headpit.
type Config struct {
	Listen    string `yaml:"listen"`
	BasePath  string `yaml:"base_path"`
	PublicURL string `yaml:"public_url"`
	// SignOutURL is where the "Sign out" link leads: the proxy's logout, with a way back
	// (Authelia: https://auth.example.org/logout?rd=<headpit's URL>). Empty, no link.
	SignOutURL string          `yaml:"sign_out_url"`
	Auth       AuthConfig      `yaml:"auth"`
	Headscale  HeadscaleConfig `yaml:"headscale"`
	SSH        SSHConfig       `yaml:"ssh"`
	Grants     GrantsConfig    `yaml:"grants"`
}

// NameHeaderOff as auth.name_header turns the display name off, for a proxy that neither sets
// nor clears the header.
const NameHeaderOff = "-"

// ListenSystemd is the listen value that takes the socket systemd passes (socket activation).
const ListenSystemd = "systemd"

// AuthConfig controls reverse-proxy authentication.
type AuthConfig struct {
	UserHeader string `yaml:"user_header"`
	// NameHeader holds the person's display name (Authelia's Remote-Name), shown instead of
	// the user name where present. Only shown, never trusted for a decision; NameHeaderOff
	// shows the user name always.
	NameHeader string `yaml:"name_header"`
	// DevUser names the person of requests without the header, for local development only:
	// it is refused unless headpit listens on a loopback TCP address.
	DevUser string `yaml:"dev_user"`
	// TrustedProxies are the addresses (CIDRs) whose identity header headpit believes. A TCP
	// listener on anything but loopback needs them: else anyone who reaches it could name
	// themselves in the header.
	TrustedProxies []string `yaml:"trusted_proxies"`
	// GroupsHeader names the person's groups (Authelia's Remote-Groups, Authentik's
	// X-authentik-groups, oauth2-proxy's X-Forwarded-Groups), in one header or repeated.
	GroupsHeader string `yaml:"groups_header"`
	// GroupsSeparator splits a groups header: "," for most proxies, "|" for Authentik.
	GroupsSeparator string `yaml:"groups_separator"`
	// RequiredGroups and RequiredUsers, when either is set, admit only a person named in
	// RequiredUsers or in one of RequiredGroups; else the proxy decides alone. A check of
	// headpit's own behind the proxy's: a rule there that lets more people through does not
	// open headpit to them. RequiredUsers serves a proxy that names no groups.
	RequiredGroups []string `yaml:"required_groups"`
	RequiredUsers  []string `yaml:"required_users"`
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
	// DecisionsFile keeps the approvals and refusals across restarts (optional).
	DecisionsFile string `yaml:"decisions_file"`
}

// GrantsConfig controls temporary root grants: a directory of grant files and the
// settings file that limits them.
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
			UserHeader:      "Remote-User",
			NameHeader:      "Remote-Name",
			GroupsHeader:    "Remote-Groups",
			GroupsSeparator: ",",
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
	if err := applyEnv(&cfg); err != nil {
		return Config{}, err
	}
	cfg.normalize()
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func applyEnv(cfg *Config) error {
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
	// SIGN_OUT_URL is the name the family's other apps read; headpit's own wins.
	setStr("SIGN_OUT_URL", &cfg.SignOutURL)
	setStr("HEADPIT_SIGN_OUT_URL", &cfg.SignOutURL)
	setStr("HEADPIT_USER_HEADER", &cfg.Auth.UserHeader)
	setStr("HEADPIT_NAME_HEADER", &cfg.Auth.NameHeader)
	setStr("HEADPIT_GROUPS_HEADER", &cfg.Auth.GroupsHeader)
	if v, ok := os.LookupEnv("HEADPIT_GROUPS_SEPARATOR"); ok && v != "" {
		cfg.Auth.GroupsSeparator = v
	}
	if v := os.Getenv("HEADPIT_REQUIRED_GROUPS"); v != "" {
		cfg.Auth.RequiredGroups = strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' })
	}
	if v := os.Getenv("HEADPIT_REQUIRED_USERS"); v != "" {
		cfg.Auth.RequiredUsers = strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' })
	}
	setStr("HEADPIT_DEV_USER", &cfg.Auth.DevUser)
	setStr("HEADPIT_HEADSCALE_URL", &cfg.Headscale.URL)
	setStr("HEADPIT_API_KEY_FILE", &cfg.Headscale.APIKeyFile)
	setStr("HEADPIT_HEADSCALE_CONFIG_FILE", &cfg.Headscale.ConfigFile)
	setStr("HEADPIT_HEADSCALE_POLICY_FILE", &cfg.Headscale.PolicyFile)
	setStr("HEADPIT_PENDING_FILE", &cfg.SSH.PendingFile)
	setStr("HEADPIT_DECISIONS_FILE", &cfg.SSH.DecisionsFile)
	setStr("HEADPIT_GRANTS_DIR", &cfg.Grants.Dir)
	setStr("HEADPIT_GRANTS_SETTINGS_FILE", &cfg.Grants.SettingsFile)
	if v := os.Getenv("HEADPIT_TRUSTED_PROXIES"); v != "" {
		cfg.Auth.TrustedProxies = strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' })
	}
	if v := os.Getenv("HEADPIT_PENDING_WINDOW"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("HEADPIT_PENDING_WINDOW %q: %w", v, err)
		}
		cfg.SSH.PendingWindow = d
	}
	return nil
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
	if c.Auth.NameHeader == "" {
		c.Auth.NameHeader = "Remote-Name"
	}
	if c.Auth.GroupsHeader == "" {
		c.Auth.GroupsHeader = "Remote-Groups"
	}
	if c.Auth.GroupsSeparator == "" {
		c.Auth.GroupsSeparator = ","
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
	for _, g := range c.Auth.RequiredGroups {
		if strings.TrimSpace(g) == "" || strings.Contains(g, c.Auth.GroupsSeparator) {
			errs = append(errs, fmt.Errorf("auth.required_groups: %q is not a group name", g))
		}
	}
	for _, u := range c.Auth.RequiredUsers {
		if strings.TrimSpace(u) == "" {
			errs = append(errs, errors.New("auth.required_users: an empty name"))
		}
	}
	if _, err := c.TrustedNets(); err != nil {
		errs = append(errs, err)
	}
	if c.Auth.DevUser != "" && !c.ListensOnLoopback() {
		errs = append(errs, fmt.Errorf("auth.dev_user only works with a loopback TCP listen address, not %q", c.Listen))
	}
	if c.ListensOnNetwork() && len(c.Auth.TrustedProxies) == 0 {
		errs = append(errs, fmt.Errorf(
			"listen %q reaches beyond loopback: set auth.trusted_proxies to the proxy's addresses", c.Listen))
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
	if c.SignOutURL != "" && !validSignOutURL(c.SignOutURL) {
		errs = append(errs, fmt.Errorf("sign_out_url %q must be an http(s) URL or a path starting with /", c.SignOutURL))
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

// validSignOutURL reports whether raw is an absolute http(s) URL or a path on this host (not
// "//host", which a browser reads as another host).
func validSignOutURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || strings.ContainsAny(raw, " \t\r\n") {
		return false
	}
	if u.Scheme == "" && u.Host == "" {
		return strings.HasPrefix(raw, "/") && !strings.HasPrefix(raw, "//")
	}
	return (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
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

// ListensOnLoopback reports whether Listen is a TCP address on the loopback interface.
func (c Config) ListensOnLoopback() bool {
	host, ok := c.tcpHost()
	if !ok {
		return false
	}
	if host == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsLoopback()
}

// ListensOnNetwork reports whether Listen is a TCP address others than local processes reach.
func (c Config) ListensOnNetwork() bool {
	_, ok := c.tcpHost()
	return ok && !c.ListensOnLoopback()
}

func (c Config) tcpHost() (string, bool) {
	if c.Listen == ListenSystemd || strings.HasPrefix(c.Listen, "unix:") {
		return "", false
	}
	host, _, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return "", false
	}
	return host, true
}

// TrustedNets parses auth.trusted_proxies (addresses or CIDRs).
func (c Config) TrustedNets() ([]netip.Prefix, error) {
	nets := make([]netip.Prefix, 0, len(c.Auth.TrustedProxies))
	for _, raw := range c.Auth.TrustedProxies {
		raw = strings.TrimSpace(raw)
		if p, err := netip.ParsePrefix(raw); err == nil {
			nets = append(nets, p.Masked())
			continue
		}
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			return nil, fmt.Errorf("auth.trusted_proxies: %q is neither an address nor a CIDR", raw)
		}
		nets = append(nets, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return nets, nil
}

// GrantsEnabled reports whether temporary root grants are configured.
func (c Config) GrantsEnabled() bool {
	return c.Grants.Dir != "" && c.Grants.SettingsFile != ""
}

// PendingEnabled reports whether pending SSH log parsing is configured.
func (c Config) PendingEnabled() bool {
	return c.SSH.PendingFile != ""
}
