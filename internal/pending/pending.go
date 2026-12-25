// SPDX-License-Identifier: GPL-3.0-or-later

// Package pending parses Headscale's "SSH check pending" log lines and tracks recent decisions.
package pending

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	maxRecentDecisions = 50
	decisionRetention  = 24 * time.Hour
)

// AuthIDPattern matches Headscale's auth request identifiers.
var AuthIDPattern = regexp.MustCompile(`^hskey-authreq-[A-Za-z0-9_-]{8,64}$`)

// logLine matches Headscale's text log lines, as a filter of its log writes them to the pending file.
var logLine = regexp.MustCompile(
	`^(?P<time>\S+) .*SSH check pending.*auth_id=(?P<id>\S+).*dst_node_id=(?P<dst>\d+)` +
		`.*local_user=(?P<user>\S+).*src_node_id=(?P<src>\d+)`,
)

// Request represents one pending Tailscale SSH approval request.
type Request struct {
	ID      string    `json:"id"`
	Time    time.Time `json:"time"`
	SrcNode string    `json:"src"`
	DstNode string    `json:"dst"`
	User    string    `json:"user"`
}

// Decision records an admin approval or rejection made through headpit.
type Decision struct {
	ID       string    `json:"id"`
	Action   string    `json:"action"` // "approved" or "refused"
	By       string    `json:"by"`
	At       time.Time `json:"at"`
	SrcLabel string    `json:"src_label,omitempty"`
	DstLabel string    `json:"dst_label,omitempty"`
	User     string    `json:"user,omitempty"`
}

// Tracker reads pending SSH approval requests from a log file and tracks in-memory decisions.
type Tracker struct {
	path   string
	window time.Duration

	mu      sync.RWMutex
	decided map[string]Decision
	recent  []Decision
	// stateFile keeps the decisions across restarts (Headscale's log names no decision): else
	// a session decided before a restart would wait again for the rest of the window.
	stateFile string
}

// NewTracker constructs a pending SSH approval tracker.
func NewTracker(path string, window time.Duration) *Tracker {
	if window <= 0 {
		window = 15 * time.Minute
	}
	return &Tracker{
		path:    path,
		window:  window,
		decided: make(map[string]Decision),
	}
}

// Persist loads the decisions kept in file and keeps each new one there.
func (t *Tracker) Persist(file string, now time.Time) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.stateFile = file
	data, err := os.ReadFile(file)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read decisions: %w", err)
	}
	var saved []Decision
	if err := json.Unmarshal(data, &saved); err != nil {
		return fmt.Errorf("parse decisions %s: %w", file, err)
	}
	cutoff := now.Add(-decisionRetention)
	for _, d := range saved {
		if d.At.Before(cutoff) || !AuthIDPattern.MatchString(d.ID) {
			continue
		}
		t.decided[d.ID] = d
		t.recent = append(t.recent, d)
	}
	sort.Slice(t.recent, func(i, j int) bool { return t.recent[i].At.After(t.recent[j].At) })
	if len(t.recent) > maxRecentDecisions {
		t.recent = t.recent[:maxRecentDecisions]
	}
	return nil
}

// save writes the recent decisions to the state file (atomically); t.mu is held.
func (t *Tracker) save() error {
	if t.stateFile == "" {
		return nil
	}
	data, err := json.Marshal(t.recent)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(t.stateFile), ".decisions-*.tmp")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), t.stateFile)
}

// Enabled reports whether a pending log file is configured.
func (t *Tracker) Enabled() bool {
	return t.path != ""
}

// Window is how long a request counts as waiting after its log line.
func (t *Tracker) Window() time.Duration {
	return t.window
}

// List parses the configured pending log file and returns undecided requests within the window,
// newest first; an unreadable file gives none (ListErr tells the two apart).
func (t *Tracker) List(now time.Time) []Request {
	reqs, _ := t.ListErr(now)
	return reqs
}

// ListErr is List with the reason the log could not be read: an empty queue is only
// reassuring when the log was read. Without a configured file it returns no requests and no
// error (Enabled tells).
func (t *Tracker) ListErr(now time.Time) ([]Request, error) {
	if t.path == "" {
		return nil, nil
	}
	data, err := os.ReadFile(t.path)
	if err != nil {
		return nil, fmt.Errorf("read pending log: %w", err)
	}
	return t.Parse(string(data), now), nil
}

// Parse extracts undecided pending requests from raw log text, newest first.
func (t *Tracker) Parse(text string, now time.Time) []Request {
	t.mu.RLock()
	decided := make(map[string]struct{}, len(t.decided))
	for id := range t.decided {
		decided[id] = struct{}{}
	}
	t.mu.RUnlock()

	found := make(map[string]Request)
	for _, line := range strings.Split(text, "\n") {
		m := logLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		tsRaw, id, dst, user, src := m[1], m[2], m[3], m[4], m[5]
		if !AuthIDPattern.MatchString(id) {
			continue
		}
		if _, done := decided[id]; done {
			continue
		}
		ts, err := parseTimestamp(tsRaw)
		if err != nil {
			continue
		}
		age := now.Sub(ts)
		if age <= t.window && age >= -5*time.Minute {
			found[id] = Request{
				ID:      id,
				Time:    ts,
				SrcNode: src,
				DstNode: dst,
				User:    user,
			}
		}
	}
	out := make([]Request, 0, len(found))
	for _, r := range found {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Time.Equal(out[j].Time) {
			return out[i].Time.After(out[j].Time)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// Record marks an auth ID as decided so it leaves the pending list immediately; an error
// means only that the decision may show as waiting again after a restart.
func (t *Tracker) Record(d Decision) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if d.At.IsZero() {
		d.At = time.Now().UTC()
	}
	t.decided[d.ID] = d
	t.recent = append([]Decision{d}, t.recent...)
	if len(t.recent) > maxRecentDecisions {
		t.recent = t.recent[:maxRecentDecisions]
	}
	cutoff := d.At.Add(-decisionRetention)
	for id, old := range t.decided {
		if old.At.Before(cutoff) {
			delete(t.decided, id)
		}
	}
	return t.save()
}

// Recent returns the most recent decisions made since startup, newest first.
func (t *Tracker) Recent() []Decision {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make([]Decision, len(t.recent))
	copy(out, t.recent)
	return out
}

func parseTimestamp(raw string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t, nil
	}
	if len(raw) >= 19 {
		return time.Parse("2006-01-02T15:04:05", raw[:19])
	}
	return time.Time{}, os.ErrInvalid
}
