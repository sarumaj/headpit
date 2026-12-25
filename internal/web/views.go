// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"fmt"
	"html/template"
	"strings"
	"time"
	"unicode/utf8"

	"git.ciepiela.org/dawid/headpit/internal/grants"
	"git.ciepiela.org/dawid/headpit/internal/headscale"
	"git.ciepiela.org/dawid/headpit/internal/pending"
)

// BaseView holds common layout fields shared by every page.
type BaseView struct {
	Title    string
	Nav      string
	BasePath string
	// Person is the user name the proxy sends (Remote-User); Name what the page shows for
	// them (Remote-Name, else Person).
	Person string
	Name   string
	// SignOutURL leads to the proxy's logout (sign_out_url); empty, no link.
	SignOutURL     string
	Version        string
	Flash          *Flash
	PendingCount   int
	GrantsCount    int
	PendingIDs     string
	GrantsEnabled  bool
	PendingEnabled bool
	// LoginServer is the address devices sign in at (tailscale up --login-server).
	LoginServer string
}

// PendingRow pairs a raw pending SSH request with resolved node display names.
type PendingRow struct {
	pending.Request
	SrcLabel string
	// SrcUser is the person whose device asks (empty for a tagged device).
	SrcUser  string
	DstLabel string
}

// OverviewView is the data model for templates/overview.html.
type OverviewView struct {
	BaseView
	APIError       string
	NodesTotal     int
	NodesOnline    int
	NodesOffline   int
	ServersTotal   int
	EphemeralTotal int
	UsersTotal     int
	PendingRoutes  int
	Pending        []PendingRow
	Grants         []grants.Grant
	GrantSettings  grants.Settings
	Users          []headscale.User
	EphemeralNodes []headscale.Node
	OfflineNodes   []headscale.Node
	Now            time.Time
}

// SSHView is the data model for templates/ssh.html.
type SSHView struct {
	BaseView
	APIError      string
	Pending       []PendingRow
	FocusID       string
	FocusValid    bool
	FocusMatched  bool
	Grants        []grants.Grant
	GrantSettings grants.Settings
	Recent        []pending.Decision
	Now           time.Time
}

// NodesView is the data model for templates/nodes.html.
type NodesView struct {
	BaseView
	APIError string
	Nodes    []headscale.Node
	Total    int
	Users    []headscale.User
	Filter   string
	Query    string
	Now      time.Time
}

// RouteOption represents one advertised or approved route on a node; the two exit routes
// are one option (Value exitRoutesValue), approved and refused together.
type RouteOption struct {
	Value     string
	Prefix    string
	Approved  bool
	Available bool
	ExitNode  bool
}

// NodeDetailView is the data model for templates/node.html.
type NodeDetailView struct {
	BaseView
	Node     headscale.Node
	Routes   []RouteOption
	TagsText string
	Now      time.Time
}

// UserRow pairs a Headscale user with their node count.
type UserRow struct {
	headscale.User
	NodeCount int
}

// UsersView is the data model for templates/users.html.
type UsersView struct {
	BaseView
	APIError string
	Users    []UserRow
	Now      time.Time
}

// KeysView is the data model for templates/keys.html.
type KeysView struct {
	BaseView
	APIError    string
	Users       []headscale.User
	PreAuthKeys []headscale.PreAuthKey
	// HiddenKeys counts the used and expired pre-auth keys left out unless ShowAll.
	HiddenKeys int
	ShowAll    bool
	APIKeys    []headscale.APIKey
	Now        time.Time
}

// PolicyView is the data model for templates/policy.html.
type PolicyView struct {
	BaseView
	APIError  string
	Mode      string
	ReadOnly  bool
	Policy    string
	UpdatedAt string
	Now       time.Time
}

// SettingsView is the data model for templates/settings.html.
type SettingsView struct {
	BaseView
	APIError     string
	Healthy      bool
	LatencyMS    int64
	HeadscaleURL string
	ServerConfig *headscale.ServerConfig
	ConfigError  string
	Now          time.Time
}

func (s *Server) templateFuncs() template.FuncMap {
	return template.FuncMap{
		"initial": func(name string) string {
			name = strings.TrimSpace(name)
			if name == "" {
				return "?"
			}
			r, _ := utf8.DecodeRuneInString(name)
			return strings.ToUpper(string(r))
		},
		"clock": func(t time.Time) string {
			if t.IsZero() {
				return "—"
			}
			return t.Local().Format("15:04")
		},
		"fmtTime": func(raw string) string {
			if raw == "" || strings.HasPrefix(raw, "0001-01-01") {
				return "—"
			}
			t, err := time.Parse(time.RFC3339Nano, raw)
			if err != nil {
				return raw
			}
			return t.Local().Format("2006-01-02 15:04")
		},
		"ago": func(raw string, now time.Time) string {
			if raw == "" || strings.HasPrefix(raw, "0001-01-01") {
				return "never"
			}
			t, err := time.Parse(time.RFC3339Nano, raw)
			if err != nil {
				return raw
			}
			return humanDuration(now.Sub(t)) + " ago"
		},
		"agoTime": func(t, now time.Time) string {
			if t.IsZero() {
				return "—"
			}
			d := now.Sub(t)
			if d < 0 {
				return "just now"
			}
			return humanDuration(d) + " ago"
		},
		"until": func(t, now time.Time) string {
			d := t.Sub(now)
			if d <= 0 {
				return "expired"
			}
			return humanDuration(d) + " left"
		},
		"untilStr": func(raw string, now time.Time) string {
			if raw == "" || strings.HasPrefix(raw, "0001-01-01") {
				return "never"
			}
			t, err := time.Parse(time.RFC3339Nano, raw)
			if err != nil {
				return raw
			}
			d := t.Sub(now)
			if d <= 0 {
				return "expired"
			}
			return humanDuration(d)
		},
		"join":       strings.Join,
		"routeCount": headscale.CountRoutes,
		"registerMethod": func(raw string) string {
			name := strings.ToLower(strings.TrimPrefix(raw, "REGISTER_METHOD_"))
			if name == "" || name == "unspecified" {
				return "—"
			}
			return strings.ReplaceAll(name, "_", " ")
		},
		"shortKey": func(k string) string {
			if len(k) <= 22 {
				return k
			}
			return k[:14] + "…" + k[len(k)-6:]
		},
		"expiresSoon": func(k headscale.APIKey, now time.Time) bool {
			return k.ExpiresSoon(now, 30*24*time.Hour)
		},
	}
}

func humanDuration(d time.Duration) string {
	if d < 0 {
		d = -d
	}
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 48*time.Hour:
		// Hours and minutes: whole hours alone read 1 h 59 min as "1h", an hour short.
		h, m := int(d.Hours()), int(d.Minutes())%60
		if m == 0 {
			return fmt.Sprintf("%dh", h)
		}
		return fmt.Sprintf("%dh %dm", h, m)
	default:
		days, h := int(d.Hours()/24), int(d.Hours())%24
		if h == 0 || days >= 7 {
			return fmt.Sprintf("%dd", days)
		}
		return fmt.Sprintf("%dd %dh", days, h)
	}
}
