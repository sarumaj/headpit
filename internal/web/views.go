// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"fmt"
	"html"
	"html/template"
	"strings"
	"time"
	"unicode/utf8"

	"git.ciepiela.org/dawid/headpit/internal/grants"
	"git.ciepiela.org/dawid/headpit/internal/headscale"
	"git.ciepiela.org/dawid/headpit/internal/pending"
	"git.ciepiela.org/dawid/headpit/internal/policy"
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
	// Root marks a request for the root account.
	Root bool
	// Grant is the temporary root grant running on the server asked for, if any.
	Grant *grants.Grant
	// Expires is when the request leaves the queue (its log line plus ssh.pending_window).
	Expires time.Time
}

// PendingPanel is the data of the pending requests panel (templates/parts.html), which the
// overview and the SSH page show and /api/pending sends alone to update it in place.
type PendingPanel struct {
	BasePath string
	// View is "overview" or "ssh": the overview shows the panel only when something waits.
	View string
	// Enabled is false without ssh.pending_file; Err says why a configured log could not be
	// read: then an empty Rows means "unknown", never "nothing waits".
	Enabled       bool
	Err           string
	GrantsEnabled bool
	Rows          []PendingRow
	// IDs lists the waiting requests' auth IDs (comma separated), which the live poll compares,
	// with Rev, a digest of what the cards show besides (names, root grants).
	IDs          string
	Rev          string
	FocusID      string
	FocusValid   bool
	FocusMatched bool
	// Redirect is where a decision returns to.
	Redirect string
	Now      time.Time
}

// State is the panel's state for the live poll: "off", "error" or "ok".
func (p PendingPanel) State() string {
	switch {
	case !p.Enabled:
		return "off"
	case p.Err != "":
		return "error"
	}
	return "ok"
}

// OverviewView is the data model for templates/overview.html.
type OverviewView struct {
	BaseView
	PendingPanel PendingPanel
	// KeyUser is the user ID the quick key form selects.
	KeyUser        string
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
	// Attention lists what wants a look soon: expired and expiring keys of nodes, keys and
	// headpit's own API key.
	Attention []AttentionItem
	// Unchecked names the lists the attention check could not read.
	Unchecked []string
	// UsersFailed disables the forms that need the user list.
	UsersFailed bool
	// ConnectOpen opens the connection guide: no device has joined yet.
	ConnectOpen bool
	Now         time.Time
}

// AttentionItem is one line of the overview's "Needs attention": an object, what is up with
// it (and since or until when), and the step that helps.
type AttentionItem struct {
	Kind       string // "danger" or "warn"
	Label      string
	Href       string
	Text       string
	At         time.Time
	AtMode     string
	Action     string
	ActionHref string
}

// SSHView is the data model for templates/ssh.html.
type SSHView struct {
	BaseView
	APIError      string
	PendingPanel  PendingPanel
	FocusID       string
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
	// Shown counts the nodes that match Query; the others are in Nodes, hidden.
	Shown int
	// NodesFailed: the node list could not be loaded (an empty one is no empty mesh then).
	NodesFailed bool
	// Sort is "" (online first, by name), "seen" (longest offline first) or "expiry".
	Sort string
	// UsersFailed disables registering, which needs the user list.
	UsersFailed bool
	Now         time.Time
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
	// BaseDomain is MagicDNS's domain (from Headscale's configuration), for the rename hint.
	BaseDomain string
	Now        time.Time
}

// UserRow pairs a Headscale user with their node count.
type UserRow struct {
	headscale.User
	NodeCount int
}

// UsersView is the data model for templates/users.html.
type UsersView struct {
	BaseView
	// UsersFailed: the user list could not be loaded.
	UsersFailed bool
	APIError    string
	Users       []UserRow
	Now         time.Time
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
	// PreAuthFailed and APIKeysFailed say which list could not be loaded.
	PreAuthFailed bool
	APIKeysFailed bool
	// OwnAPIKey is the prefix of the API key headpit itself uses, if listed.
	OwnAPIKey string
	// UsersFailed disables the pre-auth key form, which needs the user list.
	UsersFailed bool
	// Form fills the pre-auth key form: a preset, else what was submitted last.
	Form KeyForm
	// APIExpiresIn is the API key lifetime to show (the submitted one after an error).
	APIExpiresIn string
	Now          time.Time
}

// KeyForm holds the pre-auth key form's values.
type KeyForm struct {
	Preset    string
	User      string // a user ID, or empty for a tag-only key
	ExpiresIn string // one of keyExpiryChoices, or "custom"
	Custom    string
	Tags      string
	Ephemeral bool
	Reusable  bool
}

// keyExpiryChoices are the lifetimes the key form offers before "custom".
var keyExpiryChoices = []struct{ Value, Label string }{
	{"1h", "1 hour"},
	{"24h", "1 day"},
	{"7d", "7 days"},
	{"30d", "30 days"},
}

// PolicyView is the data model for templates/policy.html.
type PolicyView struct {
	BaseView
	APIError  string
	Mode      string
	ReadOnly  bool
	Policy    string
	UpdatedAt string
	// Summary is the policy in words; SummaryError says why there is none.
	Summary      *policy.Summary
	SummaryError string
	Now          time.Time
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
	assets := map[string]string{"app.css": assetVersion("app.css"), "app.js": assetVersion("app.js")}
	return template.FuncMap{
		"asset": func(name string) string { return assets[name] },
		"initial": func(name string) string {
			name = strings.TrimSpace(name)
			if name == "" {
				return "?"
			}
			r, _ := utf8.DecodeRuneInString(name)
			return strings.ToUpper(string(r))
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
		"tt":               timeTag,
		"keyExpiryChoices": func() any { return keyExpiryChoices },
		"ttStr":            timeTagString,
		"join":             strings.Join,
		"nodeMatches": func(n headscale.Node, query string) bool {
			return query == "" || nodeMatches(n, strings.ToLower(query))
		},
		"nodeFilters": func() any { return nodeFilters },
		"statusArgs": func(n headscale.Node, now time.Time) any {
			return struct {
				Node headscale.Node
				Now  time.Time
			}{n, now}
		},
		"expiresWithinWeek": func(n headscale.Node, now time.Time) bool {
			return n.ExpiresWithin(now, 7*24*time.Hour)
		},
		"keyExpiresWithinWeek": func(k headscale.PreAuthKey, now time.Time) bool {
			t, err := time.Parse(time.RFC3339Nano, k.Expiration)
			return err == nil && t.After(now) && t.Before(now.Add(7*24*time.Hour))
		},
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

// Time modes of timeTag: how a moment reads on the page.
const (
	timeClock     = "clock"     // 16:23, or 3 Jan 16:23 on another day
	timeDate      = "date"      // 2026-01-03 16:23
	timeAgo       = "ago"       // 3m ago
	timeLeft      = "left"      // 24m left, or ended
	timeClockAgo  = "clockago"  // 16:23 (3m ago)
	timeClockLeft = "clockleft" // 16:49 (24m left)
	timeIn        = "in"        // in 24m, or now
)

// timeTag renders t as a <time> element: the machine-readable moment for app.js, which
// rewrites the text in the browser's own time zone and keeps relative times current, and a
// fallback text in the server's zone, named, for a page without JavaScript. The title holds
// the full date.
func timeTag(t time.Time, mode string, now time.Time) template.HTML {
	if t.IsZero() {
		return "—"
	}
	local := t.Local()
	clock := local.Format("15:04 MST")
	if local.Format(time.DateOnly) != now.Local().Format(time.DateOnly) {
		clock = local.Format("2 Jan 15:04 MST")
	}
	ago := "just now"
	if d := now.Sub(t); d > 0 {
		ago = humanDuration(d) + " ago"
	}
	left := "ended"
	if d := t.Sub(now); d > 0 {
		left = humanDuration(d) + " left"
	}
	var text string
	switch mode {
	case timeDate:
		text = local.Format("2006-01-02 15:04 MST")
	case timeAgo:
		text = ago
	case timeLeft:
		text = left
	case timeIn:
		text = "now"
		if d := t.Sub(now); d > 0 {
			text = "in " + humanDuration(d)
		}
	case timeClockAgo:
		text = clock + " (" + ago + ")"
	case timeClockLeft:
		text = clock + " (" + left + ")"
	default:
		mode, text = timeClock, clock
	}
	return template.HTML(fmt.Sprintf( //nolint:gosec // every part is escaped
		`<time datetime="%s" data-t="%s" title="%s">%s</time>`,
		html.EscapeString(t.UTC().Format(time.RFC3339)),
		html.EscapeString(mode),
		html.EscapeString(local.Format("2006-01-02 15:04:05 MST")),
		html.EscapeString(text),
	))
}

// timeTagString is timeTag for Headscale's RFC 3339 strings; empty or zero reads empty, and
// a string that is no time reads as it is.
func timeTagString(raw, mode string, now time.Time, empty string) template.HTML {
	if raw == "" || strings.HasPrefix(raw, "0001-01-01") {
		return template.HTML(html.EscapeString(empty)) //nolint:gosec // escaped
	}
	t, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return template.HTML(html.EscapeString(raw)) //nolint:gosec // escaped
	}
	return timeTag(t, mode, now)
}

// nodeFilters are the chips above the nodes list (filterNodes knows each value).
var nodeFilters = []struct{ Value, Label string }{
	{"", "All"},
	{"online", "Online"},
	{"offline", "Offline"},
	{"servers", "Servers"},
	{"exit", "Exit nodes"},
	{"ephemeral", "Ephemeral"},
	{"routes", "Pending routes"},
}
