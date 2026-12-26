// SPDX-License-Identifier: GPL-3.0-or-later

// Package web serves headpit's HTML interface, JSON live-status endpoint, health check, and
// Prometheus metrics.
package web

import (
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"git.ciepiela.org/dawid/headpit/internal/config"
	"git.ciepiela.org/dawid/headpit/internal/grants"
	"git.ciepiela.org/dawid/headpit/internal/headscale"
	"git.ciepiela.org/dawid/headpit/internal/pending"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static/*
var staticFS embed.FS

// assetVersion returns a short hash of the embedded static file name, for its URL
// (app.css?v=<hash>): a release with a changed stylesheet or script links a new URL, so no
// browser or proxy keeps applying the previous release's copy (cached for an hour) to the
// new pages.
func assetVersion(name string) string {
	data, err := staticFS.ReadFile("static/" + name)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:6])
}

const (
	cspHeader = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
		"form-action 'self'; frame-ancestors 'none'; base-uri 'self'"
	flashTTL = 2 * time.Minute
)

// Flash holds a one-time status message (and optional one-time generated secret) shown after PRG.
type Flash struct {
	Kind       string // "ok", "warn", "danger", "info"
	Text       string
	Secret     string
	SecretHint string
	// Command is a shell command that uses the secret, shown to copy.
	Command string
	// ShareText is the secret with what a phone needs (the server), to send to it.
	ShareText string
	// QR is ShareText as a QR code (inline SVG), for a phone's camera.
	QR template.HTML
	// Detail is a second sentence: what happens now, how to undo it.
	Detail string
	// Links lead to the next steps (expire the device, revoke the grant).
	Links []FlashLink
	// Until is when what the flash names ends (a new key's expiry), shown as a time.
	Until time.Time
	// Form holds submitted values (never secrets) for the page to fill its form with again.
	Form map[string]string
	// Now is when the page shows it.
	Now     time.Time
	Person  string
	Expires time.Time
}

// FlashLink is a next step after an action.
type FlashLink struct {
	Href string
	Text string
}

// Server serves headpit's HTTP routes.
type Server struct {
	cfg     config.Config
	hs      *headscale.Client
	pending *pending.Tracker
	grants  *grants.Store
	version string
	logger  *slog.Logger
	now     func() time.Time

	// trusted are the proxies whose identity header counts (auth.trusted_proxies); empty, the
	// listener itself limits who connects (loopback, a socket).
	trusted []netip.Prefix

	pages map[string]*template.Template
	mux   *http.ServeMux

	flashMu sync.Mutex
	flashes map[string]Flash
}

// New constructs a configured Server ready to handle HTTP requests.
func New(
	cfg config.Config,
	hs *headscale.Client,
	pend *pending.Tracker,
	gr *grants.Store,
	version string,
	logger *slog.Logger,
) (*Server, error) {
	if logger == nil {
		logger = slog.Default()
	}
	s := &Server{
		cfg:     cfg,
		hs:      hs,
		pending: pend,
		grants:  gr,
		version: version,
		logger:  logger,
		now:     time.Now,
		flashes: make(map[string]Flash),
	}
	trusted, err := cfg.TrustedNets()
	if err != nil {
		return nil, err
	}
	s.trusted = trusted
	if err := s.compileTemplates(); err != nil {
		return nil, err
	}
	s.buildMux()
	return s, nil
}

func (s *Server) compileTemplates() error {
	funcs := s.templateFuncs()
	pageNames := []string{
		"overview.html",
		"ssh.html",
		"nodes.html",
		"node.html",
		"users.html",
		"keys.html",
		"policy.html",
		"settings.html",
	}
	s.pages = make(map[string]*template.Template, len(pageNames))
	for _, name := range pageNames {
		t, err := template.New("layout.html").Funcs(funcs).ParseFS(
			templateFS,
			"templates/layout.html",
			"templates/parts.html",
			"templates/"+name,
		)
		if err != nil {
			return fmt.Errorf("parse template %s: %w", name, err)
		}
		s.pages[name] = t
	}
	return nil
}

func (s *Server) buildMux() {
	mux := http.NewServeMux()
	base := s.cfg.BasePath

	// Operational endpoints on root (loopback).
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.HandleFunc("GET /metrics", s.handleMetrics)
	if base != "" {
		mux.HandleFunc("GET "+base+"/healthz", s.handleHealthz)
	}

	// Static assets (embedded).
	staticSub, _ := fs.Sub(staticFS, "static")
	fileServer := http.FileServer(http.FS(staticSub))
	mux.Handle("GET "+base+"/static/", http.StripPrefix(base+"/static/", s.staticMiddleware(fileServer)))
	mux.HandleFunc("GET "+base+"/icon.svg", s.handleIcon)

	// Authenticated UI & actions.
	if base != "" {
		mux.HandleFunc("GET "+base, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, base+"/", http.StatusFound)
		})
	}
	mux.Handle("GET "+base+"/", s.auth(http.HandlerFunc(s.handleOverview)))
	mux.Handle("GET "+base+"/ssh", s.auth(http.HandlerFunc(s.handleSSH)))
	mux.Handle("GET "+base+"/approve", s.auth(http.HandlerFunc(s.handleApproveView)))
	mux.Handle("GET "+base+"/approve/{id}", s.auth(http.HandlerFunc(s.handleApproveView)))
	mux.Handle("POST "+base+"/ssh/approve", s.authPost(http.HandlerFunc(s.handleSSHApprove)))
	mux.Handle("POST "+base+"/ssh/reject", s.authPost(http.HandlerFunc(s.handleSSHReject)))
	mux.Handle("POST "+base+"/grants/grant", s.authPost(http.HandlerFunc(s.handleGrantCreate)))
	mux.Handle("POST "+base+"/grants/revoke", s.authPost(http.HandlerFunc(s.handleGrantRevoke)))

	mux.Handle("GET "+base+"/nodes", s.auth(http.HandlerFunc(s.handleNodes)))
	mux.Handle("GET "+base+"/nodes/{id}", s.auth(http.HandlerFunc(s.handleNodeDetail)))
	mux.Handle("POST "+base+"/nodes/register", s.authPost(http.HandlerFunc(s.handleNodeRegister)))
	mux.Handle("POST "+base+"/nodes/backfill-ips", s.authPost(http.HandlerFunc(s.handleBackfillIPs)))
	mux.Handle("POST "+base+"/nodes/{id}/rename", s.authPost(http.HandlerFunc(s.handleNodeRename)))
	mux.Handle("POST "+base+"/nodes/{id}/tags", s.authPost(http.HandlerFunc(s.handleNodeTags)))
	mux.Handle("POST "+base+"/nodes/{id}/routes", s.authPost(http.HandlerFunc(s.handleNodeRoutes)))
	mux.Handle("POST "+base+"/nodes/{id}/expire", s.authPost(http.HandlerFunc(s.handleNodeExpire)))
	mux.Handle("POST "+base+"/nodes/{id}/delete", s.authPost(http.HandlerFunc(s.handleNodeDelete)))

	mux.Handle("GET "+base+"/users", s.auth(http.HandlerFunc(s.handleUsers)))
	mux.Handle("POST "+base+"/users/create", s.authPost(http.HandlerFunc(s.handleUserCreate)))
	mux.Handle("POST "+base+"/users/{id}/rename", s.authPost(http.HandlerFunc(s.handleUserRename)))
	mux.Handle("POST "+base+"/users/{id}/delete", s.authPost(http.HandlerFunc(s.handleUserDelete)))

	mux.Handle("GET "+base+"/keys", s.auth(http.HandlerFunc(s.handleKeys)))
	mux.Handle("POST "+base+"/keys/preauth/create", s.authPost(http.HandlerFunc(s.handlePreAuthCreate)))
	mux.Handle("POST "+base+"/keys/preauth/expire", s.authPost(http.HandlerFunc(s.handlePreAuthExpire)))
	mux.Handle("POST "+base+"/keys/preauth/delete", s.authPost(http.HandlerFunc(s.handlePreAuthDelete)))
	mux.Handle("POST "+base+"/keys/api/create", s.authPost(http.HandlerFunc(s.handleAPIKeyCreate)))
	mux.Handle("POST "+base+"/keys/api/expire", s.authPost(http.HandlerFunc(s.handleAPIKeyExpire)))
	mux.Handle("POST "+base+"/keys/api/delete", s.authPost(http.HandlerFunc(s.handleAPIKeyDelete)))

	mux.Handle("GET "+base+"/policy", s.auth(http.HandlerFunc(s.handlePolicy)))
	mux.Handle("POST "+base+"/policy/save", s.authPost(http.HandlerFunc(s.handlePolicySave)))
	mux.Handle("POST "+base+"/policy/check", s.authPost(http.HandlerFunc(s.handlePolicyCheck)))

	mux.Handle("GET "+base+"/settings", s.auth(http.HandlerFunc(s.handleSettings)))
	mux.Handle("GET "+base+"/api/live", s.auth(http.HandlerFunc(s.handleLiveJSON)))
	mux.Handle("GET "+base+"/api/pending", s.auth(http.HandlerFunc(s.handlePendingFragment)))

	s.mux = mux
}

// ServeHTTP dispatches HTTP requests with baseline security headers.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("Content-Security-Policy", cspHeader)
	s.mux.ServeHTTP(w, r)
}

func (s *Server) staticMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=3600")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleIcon(w http.ResponseWriter, _ *http.Request) {
	data, err := staticFS.ReadFile("static/icon.svg")
	if err != nil {
		http.Error(w, "icon missing", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "image/svg+xml")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_, _ = w.Write(data)
}

func (s *Server) person(r *http.Request) string {
	p, _ := s.identify(r)
	return p
}

// The answers to a request without a person (403).
const (
	refusedNoProxy  = "Only through the reverse proxy, signed in."
	refusedConflict = "The proxy sent the identity header twice with different values."
	refusedInvalid  = "The proxy's identity header names no valid user."
	refusedGroups   = "Signed in, but not one of the people or groups that may use headpit."
)

// identify returns the person the proxy names, or why there is none.
func (s *Server) identify(r *http.Request) (person, refusal string) {
	if !s.fromTrustedProxy(r) {
		return "", refusedNoProxy
	}
	v, ok := singleHeader(r.Header, s.cfg.Auth.UserHeader)
	switch {
	case !ok:
		return "", refusedConflict
	case v == "" && s.cfg.Auth.DevUser != "":
		return s.cfg.Auth.DevUser, ""
	case v == "":
		return "", refusedNoProxy
	case !validUser(v):
		return "", refusedInvalid
	case !s.admitted(v, r):
		return "", refusedGroups
	}
	return v, ""
}

// singleHeader returns the one value of a single-valued header, trimmed ("" when absent). A
// header sent more than once counts only when every copy says the same: differing copies (a
// proxy that adds its header to the visitor's instead of replacing it) give ok false.
func singleHeader(h http.Header, name string) (value string, ok bool) {
	for i, raw := range h.Values(name) {
		raw = strings.TrimSpace(raw)
		if i > 0 && raw != value {
			return "", false
		}
		value = raw
	}
	return value, true
}

// validUser reports whether a user name holds only letters (with their marks), digits and
// "._@+-", at most 128
// bytes: what user names and mail addresses use, nothing that would need escaping in a log
// line, a grant file or a header.
func validUser(name string) bool {
	if name == "" || len(name) > 128 || !utf8.ValidString(name) {
		return false
	}
	for _, c := range name {
		if !unicode.IsLetter(c) && !unicode.IsMark(c) && !unicode.IsDigit(c) && !strings.ContainsRune("._@+-", c) {
			return false
		}
	}
	return true
}

// maxNameRunes caps a display name in the top bar.
const maxNameRunes = 64

// displayName returns the person's name from the name header (Remote-Name) for the page, or
// the user name when the header is absent, repeated with differing values or not printable
// text, or with auth.name_header "-". It is only shown, never used for a decision.
func (s *Server) displayName(r *http.Request, person string) string {
	if s.cfg.Auth.NameHeader == config.NameHeaderOff {
		return person
	}
	v, ok := singleHeader(r.Header, s.cfg.Auth.NameHeader)
	if !ok || v == "" || !utf8.ValidString(v) {
		return person
	}
	for _, c := range v {
		if !unicode.IsPrint(c) {
			return person
		}
	}
	if runes := []rune(v); len(runes) > maxNameRunes {
		v = strings.TrimSpace(string(runes[:maxNameRunes-1])) + "…"
	}
	return v
}

// admitted reports whether the person may use headpit: named in auth.required_users or in
// one of auth.required_groups (always, when neither is set).
func (s *Server) admitted(person string, r *http.Request) bool {
	a := s.cfg.Auth
	if len(a.RequiredGroups) == 0 && len(a.RequiredUsers) == 0 {
		return true
	}
	if slices.Contains(a.RequiredUsers, person) {
		return true
	}
	for _, g := range s.groups(r) {
		if slices.Contains(a.RequiredGroups, g) {
			return true
		}
	}
	return false
}

// groups returns the person's groups from the groups header, which a proxy sends once with a
// separator or once per group.
func (s *Server) groups(r *http.Request) []string {
	var out []string
	for _, v := range r.Header.Values(s.cfg.Auth.GroupsHeader) {
		for _, g := range strings.Split(v, s.cfg.Auth.GroupsSeparator) {
			if g = strings.TrimSpace(g); g != "" {
				out = append(out, g)
			}
		}
	}
	return out
}

// fromTrustedProxy reports whether the request came from a proxy whose identity header counts.
func (s *Server) fromTrustedProxy(r *http.Request) bool {
	if len(s.trusted) == 0 {
		return true
	}
	addrPort, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	addr := addrPort.Addr().Unmap()
	for _, p := range s.trusted {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func (s *Server) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if _, refusal := s.identify(r); refusal != "" {
			http.Error(w, refusal, http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) authPost(next http.Handler) http.Handler {
	return s.auth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.validOrigin(r) {
			http.Error(w, "Cross-origin POST refused.", http.StatusForbidden)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		next.ServeHTTP(w, r)
	}))
}

// validOrigin reports whether a POST comes from headpit's own pages. A browser's
// Sec-Fetch-Site decides where it is sent: it does not depend on the referrer policy, which
// turns a form's Origin into "null" under no-referrer. Without it (an older browser, a script),
// Origin or Referer must match public_url, or the request's host without public_url.
func (s *Server) validOrigin(r *http.Request) bool {
	switch r.Header.Get("Sec-Fetch-Site") {
	case "same-origin", "none":
		return true
	case "":
	default:
		return false
	}
	source := r.Header.Get("Origin")
	if source == "" || source == "null" {
		source = r.Header.Get("Referer")
	}
	if source == "" {
		// Neither header: not a browser's cross-site form, which always names its origin.
		return s.cfg.PublicURL == ""
	}
	u, err := url.Parse(source)
	if err != nil || u.Host == "" {
		return false
	}
	if s.cfg.PublicURL == "" {
		return u.Host == r.Host
	}
	return u.Scheme+"://"+u.Host == s.cfg.PublicURL
}

func (s *Server) setFlash(person, kind, text, secret, secretHint string) string {
	return s.storeFlash(person, Flash{Kind: kind, Text: text, Secret: secret, SecretHint: secretHint})
}

// storeFlash keeps f for the person's next page and returns its ID.
func (s *Server) storeFlash(person string, f Flash) string {
	var raw [16]byte
	_, _ = rand.Read(raw[:])
	id := hex.EncodeToString(raw[:])
	now := s.now()
	f.Person = person
	f.Expires = now.Add(flashTTL)

	s.flashMu.Lock()
	defer s.flashMu.Unlock()
	for k, v := range s.flashes {
		if now.After(v.Expires) {
			delete(s.flashes, k)
		}
	}
	s.flashes[id] = f
	return id
}

// redirectFlash redirects to target, which shows f once.
func (s *Server) redirectFlash(w http.ResponseWriter, r *http.Request, target string, f Flash) {
	s.redirectToFlash(w, r, target, s.storeFlash(s.person(r), f))
}

func (s *Server) takeFlash(r *http.Request, person string) *Flash {
	id := r.URL.Query().Get("f")
	if id == "" {
		return nil
	}
	now := s.now()
	s.flashMu.Lock()
	defer s.flashMu.Unlock()
	f, ok := s.flashes[id]
	if !ok || now.After(f.Expires) || f.Person != person {
		return nil
	}
	delete(s.flashes, id)
	f.Now = now
	return &f
}

func (s *Server) redirectWithFlash(w http.ResponseWriter, r *http.Request, target, kind, text string) {
	s.redirectWithSecret(w, r, target, kind, text, "", "")
}

func (s *Server) redirectWithSecret(w http.ResponseWriter, r *http.Request, target, kind, text, secret, hint string) {
	s.redirectToFlash(w, r, target, s.setFlash(s.person(r), kind, text, secret, hint))
}

// setFlashCommand adds a command to copy to a flash that setFlash made.
func (s *Server) setFlashCommand(id, command string) {
	s.flashMu.Lock()
	defer s.flashMu.Unlock()
	if f, ok := s.flashes[id]; ok {
		f.Command = command
		s.flashes[id] = f
	}
}

// setFlashQR draws the share text of a flash that storeFlash made as a QR code; without one
// (too long to encode) the flash keeps only the text.
func (s *Server) setFlashQR(id string) {
	s.flashMu.Lock()
	defer s.flashMu.Unlock()
	f, ok := s.flashes[id]
	if !ok || f.ShareText == "" {
		return
	}
	svg, err := qrSVG(f.ShareText, "QR code with the server address and the key")
	if err != nil {
		s.logger.Warn("key QR code", "err", err)
		return
	}
	f.QR = svg
	s.flashes[id] = f
}

func (s *Server) redirectToFlash(w http.ResponseWriter, r *http.Request, target, id string) {
	dest := s.safeTarget(target)
	sep := "?"
	if strings.Contains(dest, "?") {
		sep = "&"
	}
	http.Redirect(w, r, dest+sep+"f="+url.QueryEscape(id), http.StatusSeeOther)
}

func (s *Server) safeTarget(target string) string {
	base := s.cfg.BasePath
	if target == "" {
		return base + "/"
	}
	if strings.HasPrefix(target, "/") && !strings.HasPrefix(target, "//") {
		if base == "" || target == base || strings.HasPrefix(target, base+"/") {
			return target
		}
		return base + target
	}
	return base + "/"
}

func (s *Server) render(w http.ResponseWriter, page string, data any) {
	t, ok := s.pages[page]
	if !ok {
		http.Error(w, "unknown page", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := t.ExecuteTemplate(w, page, data); err != nil {
		s.logger.Error("render template", "page", page, "err", err)
	}
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	health, err := s.hs.Health(r.Context())
	ok := err == nil && health.DatabaseConnectivity
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if !ok {
		w.WriteHeader(http.StatusServiceUnavailable)
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":    map[bool]string{true: "ok", false: "degraded"}[ok],
		"headscale": ok,
		"version":   s.version,
	})
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	now := s.now()
	ctx := r.Context()
	health, hErr := s.hs.Health(ctx)
	hsUp := 0
	if hErr == nil && health.DatabaseConnectivity {
		hsUp = 1
	}
	nodes, _ := s.hs.ListNodes(ctx, "")
	online := 0
	for _, n := range nodes {
		if n.Online {
			online++
		}
	}
	users, _ := s.hs.ListUsers(ctx)
	pend := s.pending.List(now)
	gr := s.grants.List(now)

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	fmt.Fprintf(w, "# HELP headpit_headscale_up Whether Headscale API and database are reachable (1 = up).\n")
	fmt.Fprintf(w, "# TYPE headpit_headscale_up gauge\nheadpit_headscale_up %d\n", hsUp)
	fmt.Fprintf(w, "# HELP headpit_nodes_total Total registered Headscale nodes.\n")
	fmt.Fprintf(w, "# TYPE headpit_nodes_total gauge\nheadpit_nodes_total %d\n", len(nodes))
	fmt.Fprintf(w, "# HELP headpit_nodes_online Currently online Headscale nodes.\n")
	fmt.Fprintf(w, "# TYPE headpit_nodes_online gauge\nheadpit_nodes_online %d\n", online)
	fmt.Fprintf(w, "# HELP headpit_users_total Total Headscale users.\n")
	fmt.Fprintf(w, "# TYPE headpit_users_total gauge\nheadpit_users_total %d\n", len(users))
	fmt.Fprintf(w, "# HELP headpit_pending_ssh_requests Pending Tailscale SSH sessions waiting for approval.\n")
	fmt.Fprintf(w, "# TYPE headpit_pending_ssh_requests gauge\nheadpit_pending_ssh_requests %d\n", len(pend))
	fmt.Fprintf(w, "# HELP headpit_active_root_grants Active temporary root grants.\n")
	fmt.Fprintf(w, "# TYPE headpit_active_root_grants gauge\nheadpit_active_root_grants %d\n", len(gr))
}
