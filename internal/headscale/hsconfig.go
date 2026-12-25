// SPDX-License-Identifier: GPL-3.0-or-later

package headscale

import (
	"cmp"
	"fmt"
	"os"
	"strings"

	"go.yaml.in/yaml/v4"
)

// ServerConfig holds a read-only summary of Headscale's config.yaml plus its redacted YAML.
type ServerConfig struct {
	ServerURL        string
	IPv4Prefix       string
	IPv6Prefix       string
	Allocation       string
	EmbeddedDERP     bool
	DERPRegionName   string
	MagicDNS         bool
	BaseDomain       string
	OverrideLocalDNS bool
	GlobalDNS        []string
	PolicyMode       string
	PolicyPath       string
	DatabaseType     string
	NodeExpiry       string
	EphemeralTimeout string
	RedactedYAML     string
}

type rawHeadscaleConfig struct {
	ServerURL string `yaml:"server_url"`
	Prefixes  struct {
		V4         string `yaml:"v4"`
		V6         string `yaml:"v6"`
		Allocation string `yaml:"allocation"`
	} `yaml:"prefixes"`
	DERP struct {
		Server struct {
			Enabled    bool   `yaml:"enabled"`
			RegionName string `yaml:"region_name"`
		} `yaml:"server"`
	} `yaml:"derp"`
	DNS struct {
		MagicDNS         bool   `yaml:"magic_dns"`
		BaseDomain       string `yaml:"base_domain"`
		OverrideLocalDNS bool   `yaml:"override_local_dns"`
		Nameservers      struct {
			Global []string `yaml:"global"`
		} `yaml:"nameservers"`
	} `yaml:"dns"`
	Policy struct {
		Mode string `yaml:"mode"`
		Path string `yaml:"path"`
	} `yaml:"policy"`
	Database struct {
		Type string `yaml:"type"`
	} `yaml:"database"`
	Node struct {
		Expiry    string `yaml:"expiry"`
		Ephemeral struct {
			InactivityTimeout string `yaml:"inactivity_timeout"`
		} `yaml:"ephemeral"`
	} `yaml:"node"`
	// Headscale's own key for the ephemeral timeout, at the top level; node.ephemeral is
	// read too, for configurations that nest it.
	EphemeralNodeInactivityTimeout string `yaml:"ephemeral_node_inactivity_timeout"`
}

// ReadServerConfig parses Headscale's config.yaml into a summary and a redacted YAML copy.
func ReadServerConfig(path string) (ServerConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return ServerConfig{}, fmt.Errorf("read headscale config: %w", err)
	}
	var raw rawHeadscaleConfig
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return ServerConfig{}, fmt.Errorf("parse headscale config: %w", err)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return ServerConfig{}, fmt.Errorf("parse headscale YAML AST: %w", err)
	}
	redactYAML(&doc)
	redacted, err := yaml.Marshal(&doc)
	if err != nil {
		return ServerConfig{}, fmt.Errorf("marshal redacted config: %w", err)
	}
	return ServerConfig{
		ServerURL:        raw.ServerURL,
		IPv4Prefix:       raw.Prefixes.V4,
		IPv6Prefix:       raw.Prefixes.V6,
		Allocation:       raw.Prefixes.Allocation,
		EmbeddedDERP:     raw.DERP.Server.Enabled,
		DERPRegionName:   raw.DERP.Server.RegionName,
		MagicDNS:         raw.DNS.MagicDNS,
		BaseDomain:       raw.DNS.BaseDomain,
		OverrideLocalDNS: raw.DNS.OverrideLocalDNS,
		GlobalDNS:        raw.DNS.Nameservers.Global,
		PolicyMode:       raw.Policy.Mode,
		PolicyPath:       raw.Policy.Path,
		DatabaseType:     raw.Database.Type,
		NodeExpiry:       raw.Node.Expiry,
		EphemeralTimeout: cmp.Or(raw.EphemeralNodeInactivityTimeout, raw.Node.Ephemeral.InactivityTimeout),
		RedactedYAML:     string(redacted),
	}, nil
}

func redactYAML(n *yaml.Node) {
	if n == nil {
		return
	}
	if n.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := strings.ToLower(n.Content[i].Value)
			if isSecretKey(k) && n.Content[i+1].Kind == yaml.ScalarNode && n.Content[i+1].Value != "" {
				n.Content[i+1].Value = "[REDACTED]"
			} else {
				redactYAML(n.Content[i+1])
			}
		}
		return
	}
	for _, child := range n.Content {
		redactYAML(child)
	}
}

func isSecretKey(k string) bool {
	if strings.HasSuffix(k, "_path") {
		return false
	}
	for _, word := range []string{"secret", "password", "token", "private_key", "api_key"} {
		if strings.Contains(k, word) {
			return true
		}
	}
	return false
}
