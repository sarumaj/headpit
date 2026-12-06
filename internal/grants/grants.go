// SPDX-License-Identifier: GPL-3.0-or-later

// Package grants manages temporary root grant JSON files, which a policy generator
// turns into SSH rules for root while they last.
package grants

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

var hostPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// Settings mirrors the settings file: the hosts that may get root grants, and their
// longest duration.
type Settings struct {
	Hosts      []string `json:"hosts"`
	MaxMinutes int      `json:"max_minutes"`
}

// Grant represents an active temporary root grant on one host.
type Grant struct {
	Host  string    `json:"host"`
	Until time.Time `json:"until"`
	By    string    `json:"by"`
}

type grantFile struct {
	Until float64 `json:"until"`
	By    string  `json:"by"`
}

// Store reads and writes grant files in a directory that the policy generator watches.
type Store struct {
	dir          string
	settingsFile string
}

// NewStore creates a grant Store. Empty dir/settingsFile disables root grants.
func NewStore(dir, settingsFile string) *Store {
	return &Store{dir: dir, settingsFile: settingsFile}
}

// Enabled reports whether root grant management is configured.
func (s *Store) Enabled() bool {
	return s.dir != "" && s.settingsFile != ""
}

// Settings reads the allowed host list and maximum grant duration from the settings file.
func (s *Store) Settings() Settings {
	if s.settingsFile == "" {
		return Settings{MaxMinutes: 120}
	}
	data, err := os.ReadFile(s.settingsFile)
	if err != nil {
		return Settings{MaxMinutes: 120}
	}
	var out Settings
	if err := json.Unmarshal(data, &out); err != nil {
		return Settings{MaxMinutes: 120}
	}
	if out.MaxMinutes <= 0 {
		out.MaxMinutes = 120
	}
	sort.Strings(out.Hosts)
	return out
}

// List returns active (non-expired) root grants sorted by host name.
func (s *Store) List(now time.Time) []Grant {
	if !s.Enabled() {
		return nil
	}
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil
	}
	var running []Grant
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		host := strings.TrimSuffix(entry.Name(), ".json")
		if !hostPattern.MatchString(host) {
			continue
		}
		data, err := os.ReadFile(filepath.Join(s.dir, entry.Name()))
		if err != nil {
			continue
		}
		var gf grantFile
		if err := json.Unmarshal(data, &gf); err != nil {
			continue
		}
		until := time.Unix(int64(gf.Until), 0)
		if until.After(now) {
			by := gf.By
			if by == "" {
				by = "?"
			}
			running = append(running, Grant{Host: host, Until: until, By: by})
		}
	}
	sort.Slice(running, func(i, j int) bool { return running[i].Host < running[j].Host })
	return running
}

// Grant writes an atomic <host>.json grant file for the given duration.
func (s *Store) Grant(host string, minutes int, by string, now time.Time) (Grant, error) {
	if !s.Enabled() {
		return Grant{}, errors.New("root grants are not enabled")
	}
	cfg := s.Settings()
	if !hostPattern.MatchString(host) || !slices.Contains(cfg.Hosts, host) {
		return Grant{}, fmt.Errorf("%s may not get root grants", host)
	}
	if minutes < 1 || minutes > cfg.MaxMinutes {
		return Grant{}, fmt.Errorf("duration must be between 1 and %d minutes", cfg.MaxMinutes)
	}
	if err := os.MkdirAll(s.dir, 0o770); err != nil {
		return Grant{}, fmt.Errorf("create grants dir: %w", err)
	}
	until := now.Add(time.Duration(minutes) * time.Minute)
	payload, err := json.Marshal(grantFile{
		Until: float64(until.Unix()),
		By:    by,
	})
	if err != nil {
		return Grant{}, err
	}
	payload = append(payload, '\n')
	tmp, err := os.CreateTemp(s.dir, ".grant-*.tmp")
	if err != nil {
		return Grant{}, fmt.Errorf("create temp grant file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		return Grant{}, fmt.Errorf("write grant file: %w", err)
	}
	if err := tmp.Chmod(0o660); err != nil {
		_ = tmp.Close()
		return Grant{}, fmt.Errorf("chmod grant file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return Grant{}, fmt.Errorf("close grant file: %w", err)
	}
	dest := filepath.Join(s.dir, host+".json")
	if err := os.Rename(tmpName, dest); err != nil {
		return Grant{}, fmt.Errorf("commit grant file: %w", err)
	}
	cleanup = false
	return Grant{Host: host, Until: until, By: by}, nil
}

// Revoke removes a host's grant file immediately.
func (s *Store) Revoke(host string) error {
	if !s.Enabled() {
		return errors.New("root grants are not enabled")
	}
	if !hostPattern.MatchString(host) {
		return fmt.Errorf("invalid host name %q", host)
	}
	err := os.Remove(filepath.Join(s.dir, host+".json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
