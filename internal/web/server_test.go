// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"git.ciepiela.org/dawid/headpit/internal/config"
	"git.ciepiela.org/dawid/headpit/internal/grants"
	"git.ciepiela.org/dawid/headpit/internal/headscale"
	"git.ciepiela.org/dawid/headpit/internal/pending"
)

type fakeHeadscale struct {
	policyMode string
	approved   []string
	rejected   []string
	deleted    []string
	savedPol   string
	// failUsers makes the user list fail, as an unreachable Headscale would.
	failUsers bool
	// failKeys makes the pre-auth key list fail.
	failKeys bool
	// policy is what Headscale returns as its policy (empty: {"acls":[]}).
	policy string
	// laptopExpiry is laptop-alice's key expiry (RFC 3339; empty: never).
	laptopExpiry string
	// calls records every request but the reads, as "METHOD /path" with the body's JSON.
	calls []string
}

// called reports whether a request starting with want ("METHOD /path …") reached the fake.
func (f *fakeHeadscale) called(want string) bool {
	for _, c := range f.calls {
		if strings.HasPrefix(c, want) {
			return true
		}
	}
	return false
}

type handlerTransport struct {
	h http.Handler
}

func (rt handlerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	rt.h.ServeHTTP(rec, r)
	return rec.Result(), nil
}

func newTestServer(t *testing.T, policyMode string) (*Server, *fakeHeadscale) {
	t.Helper()
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "api_key")
	_ = os.WriteFile(keyFile, []byte("hskey-api-test-key\n"), 0o600)

	now := time.Date(2026, 12, 6, 20, 30, 0, 0, time.UTC)
	pendingFile := filepath.Join(dir, "pending.log")
	_ = os.WriteFile(pendingFile, []byte(
		"2026-12-06T20:28:00Z INF SSH check pending auth_id=hskey-authreq-abcd123456 dst_node_id=1 local_user=admin src_node_id=2\n",
	), 0o644)

	settingsFile := filepath.Join(dir, "grant-settings.json")
	_ = os.WriteFile(settingsFile, []byte(`{"hosts":["web","db"],"max_minutes":60}`), 0o644)

	hsCfgFile := filepath.Join(dir, "config.yaml")
	_ = os.WriteFile(hsCfgFile, []byte(
		"server_url: https://mesh.example.org\npolicy:\n  mode: "+policyMode+"\n  path: /etc/headscale/policy.hujson\n",
	), 0o644)

	fake := &fakeHeadscale{policyMode: policyMode}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			var body []byte
			if r.Body != nil {
				body, _ = io.ReadAll(r.Body)
				r.Body = io.NopCloser(bytes.NewReader(body))
			}
			fake.calls = append(fake.calls, strings.TrimSpace(r.Method+" "+r.URL.RequestURI()+" "+string(body)))
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/health":
			_ = json.NewEncoder(w).Encode(map[string]any{"databaseConnectivity": true})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/node":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"nodes": []map[string]any{
					{
						"id": "1", "givenName": "web", "name": "web", "online": true,
						"ipAddresses": []string{"100.64.0.1"}, "tags": []string{"tag:server", "tag:host-web"},
						"availableRoutes": []string{"10.10.0.0/24"}, "approvedRoutes": []string{},
					},
					{
						"id": "2", "givenName": "laptop-alice", "name": "laptop", "online": true,
						"ipAddresses": []string{"100.64.0.2"},
						"user":        map[string]any{"id": "1", "name": "alice"},
						"preAuthKey":  map[string]any{"ephemeral": fake.laptopExpiry == ""},
						"expiry":      fake.laptopExpiry,
					},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/node/1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"node": map[string]any{
					"id": "1", "givenName": "web", "name": "web", "online": true,
					"ipAddresses": []string{"100.64.0.1"}, "tags": []string{"tag:server"},
					"availableRoutes": []string{"10.10.0.0/24", "0.0.0.0/0"},
					"approvedRoutes":  []string{"10.10.0.0/24"},
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/auth/approve":
			var b map[string]string
			_ = json.NewDecoder(r.Body).Decode(&b)
			fake.approved = append(fake.approved, b["authId"])
			_ = json.NewEncoder(w).Encode(map[string]any{})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/auth/reject":
			var b map[string]string
			_ = json.NewDecoder(r.Body).Decode(&b)
			fake.rejected = append(fake.rejected, b["authId"])
			_ = json.NewEncoder(w).Encode(map[string]any{})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/auth/register":
			_ = json.NewEncoder(w).Encode(map[string]any{"node": map[string]any{"id": "1", "givenName": "newbox"}})
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/v1/node/1/") &&
			slices.Contains([]string{"rename", "tags", "approve_routes", "expire"}, strings.Split(r.URL.Path, "/")[5]):
			_ = json.NewEncoder(w).Encode(map[string]any{"node": map[string]any{"id": "1", "givenName": "web-new"}})
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/node/1":
			fake.deleted = append(fake.deleted, "1")
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/user" && fake.failUsers:
			http.Error(w, `{"message":"database is locked"}`, http.StatusInternalServerError)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/user":
			_ = json.NewEncoder(w).Encode(map[string]any{"users": []map[string]any{{"id": "1", "name": "alice"}}})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/user":
			_ = json.NewEncoder(w).Encode(map[string]any{"user": map[string]any{"id": "2", "name": "anna"}})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/user/2/rename/carla":
			_ = json.NewEncoder(w).Encode(map[string]any{"user": map[string]any{"id": "2", "name": "carla"}})
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/user/2":
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/preauthkey/expire",
			r.Method == http.MethodDelete && r.URL.Path == "/api/v1/preauthkey",
			r.Method == http.MethodPost && r.URL.Path == "/api/v1/apikey/expire",
			r.Method == http.MethodDelete && r.URL.Path == "/api/v1/apikey/hskey-api-test":
			_ = json.NewEncoder(w).Encode(map[string]any{})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/node/backfillips":
			_ = json.NewEncoder(w).Encode(map[string]any{"changes": []string{}})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/preauthkey" && fake.failKeys:
			http.Error(w, `{"message":"database is locked"}`, http.StatusInternalServerError)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/preauthkey":
			_ = json.NewEncoder(w).Encode(map[string]any{"preAuthKeys": []map[string]any{
				{"id": "1", "key": "hskey-auth-usable", "expiration": "2026-12-06T21:30:00Z", "createdAt": "2026-12-06T20:00:00Z"},
				{"id": "2", "key": "hskey-auth-used", "used": true, "expiration": "2026-12-06T21:30:00Z", "createdAt": "2026-12-06T19:00:00Z"},
				{"id": "3", "key": "hskey-auth-expired", "expiration": "2026-12-06T20:00:00Z", "createdAt": "2026-12-06T18:00:00Z"},
			}})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/preauthkey":
			_ = json.NewEncoder(w).Encode(map[string]any{"preAuthKey": map[string]any{"id": "11", "key": "hskey-auth-one-time-secret"}})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/apikey":
			_ = json.NewEncoder(w).Encode(map[string]any{"apiKeys": []map[string]any{{"id": "1", "prefix": "hskey-api-test"}}})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/apikey":
			_ = json.NewEncoder(w).Encode(map[string]any{"apiKey": "hskey-api-created-secret"})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/policy":
			pol := fake.policy
			if pol == "" {
				pol = `{"acls":[]}`
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"policy": pol})
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/policy":
			var b map[string]string
			_ = json.NewDecoder(r.Body).Decode(&b)
			fake.savedPol = b["policy"]
			_ = json.NewEncoder(w).Encode(map[string]any{"policy": b["policy"]})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/policy/check":
			w.WriteHeader(http.StatusOK)
		default:
			// A path headpit should not call: the test fails, as a real Headscale would.
			t.Errorf("unexpected Headscale request %s %s", r.Method, r.URL.RequestURI())
			http.NotFound(w, r)
		}
	})

	cfg := config.Default()
	cfg.BasePath = "/admin"
	cfg.PublicURL = "https://mesh.example.org"
	cfg.Headscale.URL = "http://headscale.test"
	cfg.Headscale.APIKeyFile = keyFile
	cfg.Headscale.ConfigFile = hsCfgFile
	cfg.SSH.PendingFile = pendingFile
	cfg.Grants.Dir = filepath.Join(dir, "grants")
	cfg.Grants.SettingsFile = settingsFile

	srv, err := New(
		cfg,
		headscale.NewClientWithHTTP(cfg.Headscale.URL, cfg.Headscale.APIKeyFile, &http.Client{Transport: handlerTransport{handler}}),
		pending.NewTracker(cfg.SSH.PendingFile, cfg.SSH.PendingWindow),
		grants.NewStore(cfg.Grants.Dir, cfg.Grants.SettingsFile),
		"0.1.0-test",
		nil,
	)
	if err != nil {
		t.Fatalf("web.New: %v", err)
	}
	srv.now = func() time.Time { return now }
	return srv, fake
}

func TestAuthCSRFAndSecurityHeaders(t *testing.T) {
	srv, _ := newTestServer(t, "file")

	// Unauthenticated request to /admin/ is refused.
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/admin/", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unauthenticated GET /admin/ = %d, want 403", rec.Code)
	}
	if rec.Header().Get("X-Frame-Options") != "DENY" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("missing security headers: %v", rec.Header())
	}
	if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Errorf("missing CSP frame-ancestors: %q", rec.Header().Get("Content-Security-Policy"))
	}

	// /healthz works without auth.
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"headscale":true`) {
		t.Fatalf("GET /healthz = %d %s", rec.Code, rec.Body.String())
	}

	// Cross-origin POST is refused even with Remote-User.
	form := url.Values{"id": {"hskey-authreq-abcd123456"}}
	req := httptest.NewRequest(http.MethodPost, "/admin/ssh/approve", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Remote-User", "alice")
	req.Header.Set("Origin", "https://evil.example")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin POST = %d, want 403", rec.Code)
	}
}

func TestPostOrigin(t *testing.T) {
	srv, _ := newTestServer(t, "file")
	for _, tc := range []struct {
		name    string
		headers map[string]string
		want    bool
	}{
		// A form under Referrer-Policy no-referrer: Origin is "null", Sec-Fetch-Site tells.
		{"same-origin form, null origin", map[string]string{"Sec-Fetch-Site": "same-origin", "Origin": "null"}, true},
		{"cross-site fetch", map[string]string{"Sec-Fetch-Site": "cross-site", "Origin": "https://mesh.example.org"}, false},
		{"same-site subdomain", map[string]string{"Sec-Fetch-Site": "same-site"}, false},
		{"older browser, origin", map[string]string{"Origin": "https://mesh.example.org"}, true},
		{"older browser, referer", map[string]string{"Origin": "null", "Referer": "https://mesh.example.org/admin/ssh"}, true},
		{"older browser, null origin only", map[string]string{"Origin": "null"}, false},
		{"other origin", map[string]string{"Origin": "https://evil.example"}, false},
		{"no headers", map[string]string{}, false},
	} {
		req := httptest.NewRequest(http.MethodPost, "/admin/ssh", nil)
		for k, v := range tc.headers {
			req.Header.Set(k, v)
		}
		if got := srv.validOrigin(req); got != tc.want {
			t.Errorf("%s: validOrigin = %v, want %v", tc.name, got, tc.want)
		}
	}

	// Without public_url, the origin must match the request's host.
	srv.cfg.PublicURL = ""
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:3380/admin/ssh", nil)
	req.Header.Set("Origin", "http://127.0.0.1:3380")
	if !srv.validOrigin(req) {
		t.Error("same-host origin without public_url refused")
	}
	req.Header.Set("Origin", "http://evil.example")
	if srv.validOrigin(req) {
		t.Error("other-host origin without public_url accepted")
	}
}

func TestAllPagesAndFlows(t *testing.T) {
	srv, fake := newTestServer(t, "file")

	for _, path := range []string{
		"/admin/",
		"/admin/ssh",
		"/admin/approve/hskey-authreq-abcd123456",
		"/admin/nodes",
		"/admin/nodes/1",
		"/admin/users",
		"/admin/keys",
		"/admin/policy",
		"/admin/settings",
		"/admin/api/live",
		"/admin/icon.svg",
		"/admin/static/app.css",
		"/admin/static/app.js",
		"/metrics",
	} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Remote-User", "alice")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("GET %s = %d, want 200", path, rec.Code)
		}
	}

	post := func(path string, form url.Values) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Remote-User", "alice")
		req.Header.Set("Origin", "https://mesh.example.org")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	// Approve the waiting SSH session.
	if kind, text := flash(t, srv, post("/admin/ssh/approve", url.Values{"id": {"hskey-authreq-abcd123456"}})); kind != "ok" ||
		len(fake.approved) != 1 || fake.approved[0] != "hskey-authreq-abcd123456" {
		t.Fatalf("approve: flash %s %q, approved %v", kind, text, fake.approved)
	}

	// Grant and revoke root: the grant file the policy generator reads comes and goes.
	grantFile := filepath.Join(srv.cfg.Grants.Dir, "web.json")
	if kind, text := flash(t, srv, post("/admin/grants/grant", url.Values{"host": {"web"}, "minutes": {"30"}})); kind != "ok" {
		t.Fatalf("grant: flash %s %q", kind, text)
	}
	data, err := os.ReadFile(grantFile)
	if err != nil || !strings.Contains(string(data), `"by":"alice"`) {
		t.Fatalf("grant file: %q, %v", data, err)
	}
	if kind, text := flash(t, srv, post("/admin/grants/grant", url.Values{"host": {"mail"}, "minutes": {"30"}})); kind != "danger" {
		t.Errorf("a grant on a host outside the settings: flash %s %q, want danger", kind, text)
	}
	if kind, text := flash(t, srv, post("/admin/grants/revoke", url.Values{"host": {"web"}})); kind != "ok" {
		t.Fatalf("revoke: flash %s %q", kind, text)
	}
	if _, err := os.Stat(grantFile); !os.IsNotExist(err) {
		t.Fatalf("grant file after revoke: %v", err)
	}

	// Create pre-auth key and verify one-time secret flash is shown once and isolated per user.
	rec := post("/admin/keys/preauth/create", url.Values{"user": {"1"}, "ephemeral": {"1"}, "expires_in": {"1h"}})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("preauth create = %d", rec.Code)
	}
	loc := rec.Header().Get("Location")
	// Another user cannot read alice's flash secret.
	otherReq := httptest.NewRequest(http.MethodGet, loc, nil)
	otherReq.Header.Set("Remote-User", "other")
	otherRec := httptest.NewRecorder()
	srv.ServeHTTP(otherRec, otherReq)
	if strings.Contains(otherRec.Body.String(), "hskey-auth-one-time-secret") {
		t.Fatal("other user must not see alice's one-time secret")
	}
	// alice sees it once.
	readReq := httptest.NewRequest(http.MethodGet, loc, nil)
	readReq.Header.Set("Remote-User", "alice")
	readRec := httptest.NewRecorder()
	srv.ServeHTTP(readRec, readReq)
	if !strings.Contains(readRec.Body.String(), "hskey-auth-one-time-secret") {
		t.Fatal("expected one-time secret in flash")
	}
	// The command to join comes with it, signing in at Headscale's server_url.
	if want := "tailscale up --login-server https://mesh.example.org --auth-key hskey-auth-one-time-secret"; !strings.Contains(readRec.Body.String(), want) {
		t.Fatalf("flash without the join command %q", want)
	}
	// Refresh does not show it again.
	againRec := httptest.NewRecorder()
	srv.ServeHTTP(againRec, readReq)
	if strings.Contains(againRec.Body.String(), "hskey-auth-one-time-secret") {
		t.Fatal("one-time secret must be deleted after first read")
	}

	// Policy save is blocked in file mode.
	if kind, _ := flash(t, srv, post("/admin/policy/save", url.Values{"policy": {`{"acls":[]}`}})); kind != "warn" || fake.savedPol != "" {
		t.Fatalf("file mode must not save the policy: flash %s, saved %q", kind, fake.savedPol)
	}

	// The other actions: each reports success and sends Headscale the request it means.
	for _, tc := range []struct {
		path string
		form url.Values
		call string
	}{
		{"/admin/nodes/register", url.Values{"user": {"alice"}, "key": {"hskey-authreq-12345678"}},
			`POST /api/v1/auth/register {"authId":"hskey-authreq-12345678","user":"alice"}`},
		{"/admin/nodes/1/rename", url.Values{"name": {"web-new"}}, "POST /api/v1/node/1/rename/web-new"},
		{"/admin/nodes/1/tags", url.Values{"tags": {"tag:server, host-web"}},
			`POST /api/v1/node/1/tags {"tags":["tag:server","tag:host-web"]}`},
		{"/admin/nodes/1/routes", url.Values{"routes": {"10.10.0.0/24", "exit"}},
			`POST /api/v1/node/1/approve_routes {"routes":["10.10.0.0/24","0.0.0.0/0","::/0"]}`},
		{"/admin/nodes/1/expire", url.Values{"mode": {"disable"}}, "POST /api/v1/node/1/expire?disableExpiry=true"},
		{"/admin/nodes/1/delete", url.Values{}, "DELETE /api/v1/node/1"},
		{"/admin/nodes/backfill-ips", url.Values{}, "POST /api/v1/node/backfillips?confirmed=true"},
		{"/admin/users/create", url.Values{"name": {"anna"}}, `POST /api/v1/user {"name":"anna"`},
		{"/admin/users/2/rename", url.Values{"name": {"carla"}}, "POST /api/v1/user/2/rename/carla"},
		{"/admin/users/2/delete", url.Values{}, "DELETE /api/v1/user/2"},
		{"/admin/keys/preauth/expire", url.Values{"id": {"1"}}, `POST /api/v1/preauthkey/expire {"id":"1"}`},
		{"/admin/keys/preauth/delete", url.Values{"id": {"1"}}, "DELETE /api/v1/preauthkey?id=1"},
		{"/admin/keys/api/create", url.Values{"expires_in": {"30d"}}, `POST /api/v1/apikey {"expiration":"2027-01-05T20:30:00Z"}`},
		{"/admin/keys/api/expire", url.Values{"prefix": {"hskey-api-test"}}, `POST /api/v1/apikey/expire {"prefix":"hskey-api-test"}`},
		{"/admin/keys/api/delete", url.Values{"prefix": {"hskey-api-test"}}, "DELETE /api/v1/apikey/hskey-api-test"},
		{"/admin/policy/check", url.Values{"policy": {`{"acls":[]}`}}, `POST /api/v1/policy/check {"policy":"{\"acls\":[]}"}`},
	} {
		kind, text := flash(t, srv, post(tc.path, tc.form))
		if kind != "ok" {
			t.Errorf("POST %s: flash %s %q, want ok", tc.path, kind, text)
		}
		if !fake.called(tc.call) {
			t.Errorf("POST %s: Headscale got %q, want %q", tc.path, fake.calls, tc.call)
		}
	}

	// Saving the tags a device already has changes nothing.
	fake.calls = nil
	if kind, text := flash(t, srv, post("/admin/nodes/1/tags", url.Values{"tags": {"server"}})); kind != "info" || fake.called("POST") {
		t.Errorf("unchanged tags: flash %s %q, calls %q", kind, text, fake.calls)
	}
	// Clearing a tagged device's tags is refused before Headscale refuses it.
	if kind, _ := flash(t, srv, post("/admin/nodes/1/tags", url.Values{"tags": {""}})); kind != "danger" || fake.called("POST") {
		t.Errorf("cleared tags: flash %s, calls %q", kind, fake.calls)
	}
}

// flash follows a POST's redirect and returns the notice the page shows: its kind and text.
func flash(t *testing.T, srv *Server, rec *httptest.ResponseRecorder) (string, string) {
	t.Helper()
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST = %d, want 303: %s", rec.Code, rec.Body.String())
	}
	req := httptest.NewRequest(http.MethodGet, rec.Header().Get("Location"), nil)
	req.Header.Set("Remote-User", "alice")
	page := httptest.NewRecorder()
	srv.ServeHTTP(page, req)
	m := noticePattern.FindStringSubmatch(page.Body.String())
	if m == nil {
		t.Fatalf("no notice after redirect to %s", rec.Header().Get("Location"))
	}
	return m[1], strings.TrimSpace(m[2])
}

var noticePattern = regexp.MustCompile(`class="notice (\w+)" role="status">\s*<p>([^<]*)`)

func TestPolicyEditableInDatabaseMode(t *testing.T) {
	srv, fake := newTestServer(t, "database")

	form := url.Values{"policy": {`{"acls":[{"action":"accept"}]}`}}
	req := httptest.NewRequest(http.MethodPost, "/admin/policy/save", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Remote-User", "alice")
	req.Header.Set("Origin", "https://mesh.example.org")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || fake.savedPol == "" {
		t.Fatalf("database mode policy save failed: code=%d saved=%q", rec.Code, fake.savedPol)
	}
}

func TestHeaderOnlyFromTrustedProxies(t *testing.T) {
	srv, _ := newTestServer(t, "file")
	trusted, err := netip.ParsePrefix("10.0.0.5/32")
	if err != nil {
		t.Fatal(err)
	}
	srv.trusted = []netip.Prefix{trusted}

	for _, tc := range []struct {
		remote string
		want   int
	}{
		{"10.0.0.5:41000", http.StatusOK},
		{"10.0.0.6:41000", http.StatusForbidden},
		{"127.0.0.1:41000", http.StatusForbidden},
	} {
		req := httptest.NewRequest(http.MethodGet, "/admin/nodes", nil)
		req.RemoteAddr = tc.remote
		req.Header.Set("Remote-User", "alice")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Errorf("GET from %s = %d, want %d", tc.remote, rec.Code, tc.want)
		}
	}
}

func TestPolicySaveRefusesEmptyAndOversizedForms(t *testing.T) {
	srv, fake := newTestServer(t, "database")
	for name, body := range map[string]string{
		"empty":     url.Values{"policy": {"  \n"}}.Encode(),
		"oversized": url.Values{"policy": {strings.Repeat("x", 2<<20)}}.Encode(),
	} {
		req := httptest.NewRequest(http.MethodPost, "/admin/policy/save", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Remote-User", "alice")
		req.Header.Set("Origin", "https://mesh.example.org")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if kind, text := flash(t, srv, rec); kind != "danger" || fake.called("PUT /api/v1/policy") {
			t.Errorf("%s policy: flash %s %q, calls %q", name, kind, text, fake.calls)
		}
	}
}

func TestKeysPageHidesUsedAndExpiredKeys(t *testing.T) {
	srv, _ := newTestServer(t, "file")
	get := func(path string) string {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Remote-User", "alice")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec.Body.String()
	}
	page := get("/admin/keys")
	if !strings.Contains(page, "hskey-auth-usable") || strings.Contains(page, "hskey-auth-used") ||
		strings.Contains(page, "hskey-auth-expired") || !strings.Contains(page, "Show 2 used or expired") {
		t.Errorf("/admin/keys must list only the usable key and offer the 2 others")
	}
	page = get("/admin/keys?all=1")
	if !strings.Contains(page, "hskey-auth-used") || !strings.Contains(page, "hskey-auth-expired") {
		t.Errorf("/admin/keys?all=1 must list every key")
	}
}

func TestExitNodeIsOneRoute(t *testing.T) {
	srv, _ := newTestServer(t, "file")
	req := httptest.NewRequest(http.MethodGet, "/admin/nodes/1", nil)
	req.Header.Set("Remote-User", "alice")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	page := rec.Body.String()
	if !strings.Contains(page, `value="exit"`) || strings.Contains(page, `value="0.0.0.0/0"`) {
		t.Errorf("the node page must offer the exit node as one option")
	}
	if got := approvedRoutes([]string{"::/0", "10.0.0.0/8", "10.0.0.0/8"}); !slices.Equal(got, []string{"10.0.0.0/8", "0.0.0.0/0", "::/0"}) {
		t.Errorf("approvedRoutes = %v", got)
	}
}

func TestRequiredGroups(t *testing.T) {
	srv, _ := newTestServer(t, "file")
	srv.cfg.Auth.RequiredGroups = []string{"admins"}

	for _, tc := range []struct {
		groups string
		want   int
	}{
		{"family, admins", http.StatusOK},
		{"admins", http.StatusOK},
		{"family,two_factor", http.StatusForbidden},
		{"", http.StatusForbidden},
		{"administrators", http.StatusForbidden},
	} {
		req := httptest.NewRequest(http.MethodGet, "/admin/nodes", nil)
		req.Header.Set("Remote-User", "alice")
		if tc.groups != "" {
			req.Header.Set("Remote-Groups", tc.groups)
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Errorf("groups %q: GET = %d, want %d", tc.groups, rec.Code, tc.want)
		}
	}

	// A form needs the group too, not only the pages.
	form := url.Values{"host": {"web"}, "minutes": {"30"}}
	req := httptest.NewRequest(http.MethodPost, "/admin/grants/grant", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Remote-User", "alice")
	req.Header.Set("Remote-Groups", "family")
	req.Header.Set("Origin", "https://mesh.example.org")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "not one of") {
		t.Errorf("grant without the group = %d %q", rec.Code, rec.Body.String())
	}
}

func TestOtherProxiesHeaders(t *testing.T) {
	get := func(srv *Server, headers http.Header) int {
		req := httptest.NewRequest(http.MethodGet, "/admin/nodes", nil)
		req.Header = headers
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec.Code
	}

	// Authentik: its own header names, groups separated by "|".
	srv, _ := newTestServer(t, "file")
	srv.cfg.Auth.UserHeader = "X-authentik-username"
	srv.cfg.Auth.GroupsHeader = "X-authentik-groups"
	srv.cfg.Auth.GroupsSeparator = "|"
	srv.cfg.Auth.RequiredGroups = []string{"admins"}
	if code := get(srv, http.Header{"X-Authentik-Username": {"anna"}, "X-Authentik-Groups": {"family|admins"}}); code != http.StatusOK {
		t.Errorf("Authentik with admins = %d, want 200", code)
	}
	if code := get(srv, http.Header{"X-Authentik-Username": {"anna"}, "X-Authentik-Groups": {"family,admins"}}); code != http.StatusForbidden {
		t.Errorf("Authentik with a comma = %d, want 403", code)
	}

	// oauth2-proxy may repeat the header, one group each.
	srv, _ = newTestServer(t, "file")
	srv.cfg.Auth.UserHeader = "X-Forwarded-User"
	srv.cfg.Auth.GroupsHeader = "X-Forwarded-Groups"
	srv.cfg.Auth.RequiredGroups = []string{"admins"}
	if code := get(srv, http.Header{"X-Forwarded-User": {"anna"}, "X-Forwarded-Groups": {"family", "admins"}}); code != http.StatusOK {
		t.Errorf("repeated groups header = %d, want 200", code)
	}

	// Tailscale Serve names the person and no groups: a list of people.
	srv, _ = newTestServer(t, "file")
	srv.cfg.Auth.UserHeader = "Tailscale-User-Login"
	srv.cfg.Auth.RequiredUsers = []string{"anna@example.org"}
	if code := get(srv, http.Header{"Tailscale-User-Login": {"anna@example.org"}}); code != http.StatusOK {
		t.Errorf("listed person = %d, want 200", code)
	}
	if code := get(srv, http.Header{"Tailscale-User-Login": {"ben@example.org"}}); code != http.StatusForbidden {
		t.Errorf("unlisted person = %d, want 403", code)
	}
}

func TestConnectGuide(t *testing.T) {
	srv, _ := newTestServer(t, "file")
	req := httptest.NewRequest(http.MethodGet, "/admin/", nil)
	req.Header.Set("Remote-User", "alice")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	body := rec.Body.String()
	for _, want := range []string{
		`id="connect"`,
		"tailscale up --login-server https://mesh.example.org",
		"https://mesh.example.org/apple",
		"Use an alternate server",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("overview without %q", want)
		}
	}

	// Without Headscale's configuration, public_url is the server.
	srv.cfg.Headscale.ConfigFile = ""
	srv.cfg.PublicURL = "https://vpn.example.org"
	if got := srv.loginServer(); got != "https://vpn.example.org" {
		t.Errorf("loginServer = %q, want public_url", got)
	}
}

func TestIdentityHeaders(t *testing.T) {
	srv, _ := newTestServer(t, "file")
	get := func(headers http.Header) (int, string) {
		req := httptest.NewRequest(http.MethodGet, "/admin/nodes", nil)
		req.Header = headers
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}

	for _, tc := range []struct {
		name    string
		headers http.Header
		want    int
		body    string
	}{
		{"one value, trimmed", http.Header{"Remote-User": {"  alice "}}, http.StatusOK, "alice"},
		{"the same twice", http.Header{"Remote-User": {"alice", "alice"}}, http.StatusOK, "alice"},
		{"two people", http.Header{"Remote-User": {"alice", "mallory"}}, http.StatusForbidden, "twice"},
		{"one and an empty one", http.Header{"Remote-User": {"alice", ""}}, http.StatusForbidden, "twice"},
		{"a mail address", http.Header{"Remote-User": {"anna+mesh@example.org"}}, http.StatusOK, "anna&#43;mesh@example.org"},
		{"letters beyond ASCII", http.Header{"Remote-User": {"łukasz"}}, http.StatusOK, "łukasz"},
		{"a combining mark", http.Header{"Remote-User": {"jose\u0301"}}, http.StatusOK, "jose\u0301"},
		{"a space", http.Header{"Remote-User": {"alice smith"}}, http.StatusForbidden, "no valid user"},
		{"a quote", http.Header{"Remote-User": {`alice"`}}, http.StatusForbidden, "no valid user"},
		{"too long", http.Header{"Remote-User": {strings.Repeat("a", 129)}}, http.StatusForbidden, "no valid user"},
	} {
		code, body := get(tc.headers)
		if code != tc.want || !strings.Contains(body, tc.body) {
			t.Errorf("%s: %d, body without %q", tc.name, code, tc.body)
		}
	}
}

func TestDisplayNameAndSignOut(t *testing.T) {
	srv, _ := newTestServer(t, "file")
	page := func(headers http.Header) string {
		req := httptest.NewRequest(http.MethodGet, "/admin/", nil)
		req.Header = headers
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET / = %d", rec.Code)
		}
		return rec.Body.String()
	}

	body := page(http.Header{"Remote-User": {"alice"}, "Remote-Name": {" Alice Example "}})
	for _, want := range []string{
		`<span class="avatar" aria-hidden="true">A</span>`,
		`<span class="user-name" title="alice">Alice Example</span>`,
		`Signed in as <span title="alice">Alice Example</span>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("page without %q", want)
		}
	}
	if strings.Contains(body, "Sign out") {
		t.Error("a sign-out link without sign_out_url")
	}

	// The user name stands in for a missing, conflicting or unprintable name; a long one is cut.
	for _, name := range [][]string{nil, {"Alice", "Mallory"}, {"Al\x7fice"}} {
		h := http.Header{"Remote-User": {"alice"}}
		if name != nil {
			h["Remote-Name"] = name
		}
		if body := page(h); !strings.Contains(body, `<span class="user-name" title="alice">alice</span>`) {
			t.Errorf("name %q: not the user name", name)
		}
	}
	long := strings.Repeat("ż", 80)
	if body := page(http.Header{"Remote-User": {"alice"}, "Remote-Name": {long}}); !strings.Contains(body, strings.Repeat("ż", 63)+"…<") {
		t.Error("a long name not cut to 64 characters")
	}
	// The name is escaped like any text.
	if body := page(http.Header{"Remote-User": {"alice"}, "Remote-Name": {"<b>Al</b>"}}); strings.Contains(body, "<b>Al</b>") {
		t.Error("the name not escaped")
	}

	srv.cfg.SignOutURL = "https://auth.example.org/logout?rd=https%3A%2F%2Fmesh.example.org%2Fadmin%2F"
	body = page(http.Header{"Remote-User": {"alice"}})
	if !strings.Contains(body, `<a class="sign-out" href="https://auth.example.org/logout?rd=https%3A%2F%2Fmesh.example.org%2Fadmin%2F">Sign out</a>`) {
		t.Errorf("no sign-out link to sign_out_url in %s", body[strings.Index(body, `class="user"`):][:300])
	}
}

func TestDevUserAndCustomNameHeader(t *testing.T) {
	srv, _ := newTestServer(t, "file")
	srv.cfg.Auth.DevUser = "dev"
	code := func(h http.Header) int {
		req := httptest.NewRequest(http.MethodGet, "/admin/nodes", nil)
		req.Header = h
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec.Code
	}
	// The development person stands in for a missing or blank header, not for a bad one.
	for _, tc := range []struct {
		h    http.Header
		want int
	}{
		{http.Header{}, http.StatusOK},
		{http.Header{"Remote-User": {"  "}}, http.StatusOK},
		{http.Header{"Remote-User": {"a b"}}, http.StatusForbidden},
		{http.Header{"Remote-User": {"alice", "bob"}}, http.StatusForbidden},
	} {
		if got := code(tc.h); got != tc.want {
			t.Errorf("dev_user with %v = %d, want %d", tc.h, got, tc.want)
		}
	}

	// Another name header; a display name never admits anyone.
	srv.cfg.Auth.DevUser = ""
	srv.cfg.Auth.NameHeader = "X-Display-Name"
	srv.cfg.Auth.RequiredUsers = []string{"alice"}
	if got := code(http.Header{"Remote-User": {"bob"}, "X-Display-Name": {"alice"}}); got != http.StatusForbidden {
		t.Errorf("a display name of a listed person admitted bob: %d", got)
	}
	req := httptest.NewRequest(http.MethodGet, "/admin/", nil)
	req.Header = http.Header{"Remote-User": {"alice"}, "X-Display-Name": {"Alice"}, "Remote-Name": {"Wrong"}}
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if body := rec.Body.String(); !strings.Contains(body, `title="alice">Alice</span>`) || strings.Contains(body, "Wrong") {
		t.Error("the configured name header not the one shown")
	}

	// "-" turns the display name off.
	srv.cfg.Auth.NameHeader = config.NameHeaderOff
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if body := rec.Body.String(); !strings.Contains(body, `title="alice">alice</span>`) {
		t.Error(`name_header "-" still shows a display name`)
	}

	// A path as sign_out_url.
	srv.cfg.SignOutURL = "/logout?rd=a&x=b"
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if body := rec.Body.String(); !strings.Contains(body, `href="/logout?rd=a&amp;x=b">Sign out</a>`) {
		t.Error("no sign-out link to a path")
	}
}
