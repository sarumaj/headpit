// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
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
		"2026-12-06T20:28:00Z INF SSH check pending auth_id=hskey-authreq-abcd123456 dst_node_id=1 local_user=debug src_node_id=2\n",
	), 0o644)

	settingsFile := filepath.Join(dir, "policy-settings.json")
	_ = os.WriteFile(settingsFile, []byte(`{"hosts":["photos","cloud"],"max_minutes":60}`), 0o644)

	hsCfgFile := filepath.Join(dir, "config.yaml")
	_ = os.WriteFile(hsCfgFile, []byte(
		"server_url: https://mesh.example.org\npolicy:\n  mode: "+policyMode+"\n  path: /etc/headscale/policy.hujson\n",
	), 0o644)

	fake := &fakeHeadscale{policyMode: policyMode}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/health":
			_ = json.NewEncoder(w).Encode(map[string]any{"databaseConnectivity": true})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/node":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"nodes": []map[string]any{
					{
						"id": "1", "givenName": "photos", "name": "photos", "online": true,
						"ipAddresses": []string{"100.64.0.1"}, "tags": []string{"tag:server", "tag:host-photos"},
						"availableRoutes": []string{"10.10.0.0/24"}, "approvedRoutes": []string{},
					},
					{
						"id": "2", "givenName": "studio-dawid", "name": "studio", "online": true,
						"ipAddresses": []string{"100.64.0.2"},
						"user":        map[string]any{"id": "1", "name": "dawid"},
						"preAuthKey":  map[string]any{"ephemeral": true},
					},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/node/1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"node": map[string]any{
					"id": "1", "givenName": "photos", "name": "photos", "online": true,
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
			_ = json.NewEncoder(w).Encode(map[string]any{"node": map[string]any{"id": "3", "givenName": "newbox"}})
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/v1/node/1/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"node": map[string]any{"id": "1", "givenName": "photos-new"}})
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/node/1":
			fake.deleted = append(fake.deleted, "1")
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/user":
			_ = json.NewEncoder(w).Encode(map[string]any{"users": []map[string]any{{"id": "1", "name": "dawid"}}})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/user":
			_ = json.NewEncoder(w).Encode(map[string]any{"user": map[string]any{"id": "2", "name": "anna"}})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/preauthkey":
			_ = json.NewEncoder(w).Encode(map[string]any{"preAuthKeys": []map[string]any{}})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/preauthkey":
			_ = json.NewEncoder(w).Encode(map[string]any{"preAuthKey": map[string]any{"id": "11", "key": "hskey-auth-one-time-secret"}})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/apikey":
			_ = json.NewEncoder(w).Encode(map[string]any{"apiKeys": []map[string]any{{"id": "1", "prefix": "hskey-api-test"}}})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/apikey":
			_ = json.NewEncoder(w).Encode(map[string]any{"apiKey": "hskey-api-created-secret"})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/policy":
			_ = json.NewEncoder(w).Encode(map[string]any{"policy": `{"acls":[]}`})
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/policy":
			var b map[string]string
			_ = json.NewDecoder(r.Body).Decode(&b)
			fake.savedPol = b["policy"]
			_ = json.NewEncoder(w).Encode(map[string]any{"policy": b["policy"]})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/policy/check":
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{})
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
	req.Header.Set("Remote-User", "dawid")
	req.Header.Set("Origin", "https://evil.example")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin POST = %d, want 403", rec.Code)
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
		req.Header.Set("Remote-User", "dawid")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("GET %s = %d, want 200", path, rec.Code)
		}
	}

	post := func(path string, form url.Values) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Remote-User", "dawid")
		req.Header.Set("Origin", "https://mesh.example.org")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	// Approve pending SSH session.
	rec := post("/admin/ssh/approve", url.Values{"id": {"hskey-authreq-abcd123456"}})
	if rec.Code != http.StatusSeeOther || len(fake.approved) != 1 {
		t.Fatalf("approve failed: code=%d approved=%v", rec.Code, fake.approved)
	}

	// Grant and revoke root.
	rec = post("/admin/grants/grant", url.Values{"host": {"photos"}, "minutes": {"30"}})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("grant failed: %d", rec.Code)
	}
	rec = post("/admin/grants/revoke", url.Values{"host": {"photos"}})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("revoke failed: %d", rec.Code)
	}

	// Create pre-auth key and verify one-time secret flash is shown once and isolated per user.
	rec = post("/admin/keys/preauth/create", url.Values{"user": {"1"}, "ephemeral": {"1"}, "expires_in": {"1h"}})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("preauth create = %d", rec.Code)
	}
	loc := rec.Header().Get("Location")
	// Another user cannot read dawid's flash secret.
	otherReq := httptest.NewRequest(http.MethodGet, loc, nil)
	otherReq.Header.Set("Remote-User", "other")
	otherRec := httptest.NewRecorder()
	srv.ServeHTTP(otherRec, otherReq)
	if strings.Contains(otherRec.Body.String(), "hskey-auth-one-time-secret") {
		t.Fatal("other user must not see dawid's one-time secret")
	}
	// dawid sees it once.
	readReq := httptest.NewRequest(http.MethodGet, loc, nil)
	readReq.Header.Set("Remote-User", "dawid")
	readRec := httptest.NewRecorder()
	srv.ServeHTTP(readRec, readReq)
	if !strings.Contains(readRec.Body.String(), "hskey-auth-one-time-secret") {
		t.Fatal("expected one-time secret in flash")
	}
	// Refresh does not show it again.
	againRec := httptest.NewRecorder()
	srv.ServeHTTP(againRec, readReq)
	if strings.Contains(againRec.Body.String(), "hskey-auth-one-time-secret") {
		t.Fatal("one-time secret must be deleted after first read")
	}

	// Policy save is blocked in file mode.
	rec = post("/admin/policy/save", url.Values{"policy": {`{"acls":[]}`}})
	if rec.Code != http.StatusSeeOther || fake.savedPol != "" {
		t.Fatalf("file mode must not save policy: code=%d saved=%q", rec.Code, fake.savedPol)
	}

	// Node operations.
	for _, tc := range []struct {
		path string
		form url.Values
	}{
		{"/admin/nodes/register", url.Values{"user": {"dawid"}, "key": {"hskey-authreq-12345678"}}},
		{"/admin/nodes/1/rename", url.Values{"name": {"photos-new"}}},
		{"/admin/nodes/1/tags", url.Values{"tags": {"tag:server, host-photos"}}},
		{"/admin/nodes/1/routes", url.Values{"routes": {"10.10.0.0/24"}}},
		{"/admin/nodes/1/expire", url.Values{"mode": {"disable"}}},
		{"/admin/nodes/1/delete", url.Values{}},
		{"/admin/users/create", url.Values{"name": {"anna"}}},
		{"/admin/policy/check", url.Values{"policy": {`{"acls":[]}`}}},
	} {
		if r := post(tc.path, tc.form); r.Code != http.StatusSeeOther {
			t.Errorf("POST %s = %d, want 303", tc.path, r.Code)
		}
	}
}

func TestPolicyEditableInDatabaseMode(t *testing.T) {
	srv, fake := newTestServer(t, "database")

	form := url.Values{"policy": {`{"acls":[{"action":"accept"}]}`}}
	req := httptest.NewRequest(http.MethodPost, "/admin/policy/save", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Remote-User", "dawid")
	req.Header.Set("Origin", "https://mesh.example.org")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || fake.savedPol == "" {
		t.Fatalf("database mode policy save failed: code=%d saved=%q", rec.Code, fake.savedPol)
	}
}
