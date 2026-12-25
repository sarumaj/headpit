// SPDX-License-Identifier: GPL-3.0-or-later

package headscale

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type handlerTransport struct {
	h http.Handler
}

func (rt handlerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	rt.h.ServeHTTP(rec, r)
	return rec.Result(), nil
}

func TestClientEndpointsAndKeyReload(t *testing.T) {
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "api_key")
	if err := os.WriteFile(keyFile, []byte("hskey-api-one-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var gotAuth string
	var calls []string
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		calls = append(calls, r.Method+" "+r.URL.RequestURI())
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/health":
			_ = json.NewEncoder(w).Encode(map[string]any{"databaseConnectivity": true})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/node":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"nodes": []map[string]any{{
					"id": "1", "givenName": "web", "name": "web",
					"online": true, "tags": []string{"tag:server", "tag:host-web"},
					"availableRoutes": []string{"10.0.0.0/24", "0.0.0.0/0"},
					"approvedRoutes":  []string{"10.0.0.0/24"},
				}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/node/1":
			_ = json.NewEncoder(w).Encode(map[string]any{"node": map[string]any{"id": "1", "givenName": "web"}})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/node/1/rename/web2":
			_ = json.NewEncoder(w).Encode(map[string]any{"node": map[string]any{"id": "1", "givenName": "web2"}})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/node/1/tags":
			_ = json.NewEncoder(w).Encode(map[string]any{"node": map[string]any{"id": "1", "tags": []string{"tag:server"}}})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/node/1/approve_routes":
			_ = json.NewEncoder(w).Encode(map[string]any{"node": map[string]any{"id": "1", "approvedRoutes": []string{"10.0.0.0/24"}}})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/node/1/expire":
			_ = json.NewEncoder(w).Encode(map[string]any{"node": map[string]any{"id": "1"}})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/node/backfillips":
			_ = json.NewEncoder(w).Encode(map[string]any{"changes": []string{"node 1"}})
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/node/1":
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && (r.URL.Path == "/api/v1/auth/approve" || r.URL.Path == "/api/v1/auth/reject"):
			_ = json.NewEncoder(w).Encode(map[string]any{})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/auth/register":
			_ = json.NewEncoder(w).Encode(map[string]any{"node": map[string]any{"id": "2", "givenName": "laptop"}})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/node/register":
			_ = json.NewEncoder(w).Encode(map[string]any{"node": map[string]any{"id": "3", "givenName": "box"}})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/user":
			_ = json.NewEncoder(w).Encode(map[string]any{"users": []map[string]any{{"id": "1", "name": "alice"}}})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/user":
			_ = json.NewEncoder(w).Encode(map[string]any{"user": map[string]any{"id": "2", "name": "anna"}})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/user/2/rename/ann":
			_ = json.NewEncoder(w).Encode(map[string]any{"user": map[string]any{"id": "2", "name": "ann"}})
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/user/2":
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/preauthkey":
			_ = json.NewEncoder(w).Encode(map[string]any{"preAuthKeys": []map[string]any{{"id": "7", "key": "hskey-auth-1234567890abcdef"}}})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/preauthkey":
			_ = json.NewEncoder(w).Encode(map[string]any{"preAuthKey": map[string]any{"id": "8", "key": "hskey-auth-new"}})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/preauthkey/expire":
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/preauthkey":
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/apikey":
			_ = json.NewEncoder(w).Encode(map[string]any{"apiKeys": []map[string]any{{"id": "1", "prefix": "hskey-api-one"}}})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/apikey":
			_ = json.NewEncoder(w).Encode(map[string]any{"apiKey": "hskey-api-two-secret"})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/apikey/expire":
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/apikey/hskey-api-one":
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/policy":
			_ = json.NewEncoder(w).Encode(map[string]any{"policy": `{"acls":[]}`})
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/policy":
			_ = json.NewEncoder(w).Encode(map[string]any{"policy": `{"acls":[]}`})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/policy/check":
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"message": "not found: " + r.URL.Path})
		}
	})

	client := NewClientWithHTTP("http://headscale.test", keyFile, &http.Client{Transport: handlerTransport{handler}})
	ctx := context.Background()

	h, err := client.Health(ctx)
	if err != nil || !h.DatabaseConnectivity {
		t.Fatalf("Health failed: %+v, %v", h, err)
	}
	if gotAuth != "Bearer hskey-api-one-secret" {
		t.Fatalf("unexpected auth header %q", gotAuth)
	}

	nodes, err := client.ListNodes(ctx, "")
	if err != nil || len(nodes) != 1 || !nodes[0].IsServer() || len(nodes[0].PendingRoutes()) != 1 {
		t.Fatalf("ListNodes unexpected: %+v, %v", nodes, err)
	}
	if _, err := client.GetNode(ctx, "1"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.RenameNode(ctx, "1", "web2"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.SetNodeTags(ctx, "1", []string{"tag:server"}); err != nil {
		t.Fatal(err)
	}
	if _, err := client.SetApprovedRoutes(ctx, "1", []string{"10.0.0.0/24"}); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ExpireNode(ctx, "1", nil, true); err != nil {
		t.Fatal(err)
	}
	if ch, err := client.BackfillNodeIPs(ctx); err != nil || len(ch) != 1 {
		t.Fatalf("BackfillNodeIPs: %v %v", ch, err)
	}
	if err := client.DeleteNode(ctx, "1"); err != nil {
		t.Fatal(err)
	}
	if err := client.AuthApprove(ctx, "hskey-authreq-12345678"); err != nil {
		t.Fatal(err)
	}
	if err := client.AuthReject(ctx, "hskey-authreq-12345678"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.AuthRegister(ctx, "alice", "hskey-authreq-12345678"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.RegisterNode(ctx, "alice", "mkey:abc"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ListUsers(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := client.CreateUser(ctx, CreateUserRequest{Name: "anna"}); err != nil {
		t.Fatal(err)
	}
	if _, err := client.RenameUser(ctx, "2", "ann"); err != nil {
		t.Fatal(err)
	}
	if err := client.DeleteUser(ctx, "2"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ListPreAuthKeys(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := client.CreatePreAuthKey(ctx, CreatePreAuthKeyRequest{User: "1", Ephemeral: true}); err != nil {
		t.Fatal(err)
	}
	if err := client.ExpirePreAuthKey(ctx, "7"); err != nil {
		t.Fatal(err)
	}
	if err := client.DeletePreAuthKey(ctx, "7"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ListAPIKeys(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := client.CreateAPIKey(ctx, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := client.ExpireAPIKey(ctx, "hskey-api-one"); err != nil {
		t.Fatal(err)
	}
	if err := client.DeleteAPIKey(ctx, "hskey-api-one"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.GetPolicy(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := client.SetPolicy(ctx, `{"acls":[]}`); err != nil {
		t.Fatal(err)
	}
	if err := client.CheckPolicy(ctx, `{"acls":[]}`); err != nil {
		t.Fatal(err)
	}

	// API key file rotation is picked up when mtime changes.
	future := time.Now().Add(2 * time.Second)
	if err := os.WriteFile(keyFile, []byte("hskey-api-rotated\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(keyFile, future, future)
	if _, err := client.Health(ctx); err != nil {
		t.Fatal(err)
	}
	if gotAuth != "Bearer hskey-api-rotated" {
		t.Errorf("expected rotated API key, got %q", gotAuth)
	}

	// Error status is returned as *APIError with rpc message.
	_, err = client.GetNode(ctx, "999")
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != 404 || !strings.Contains(apiErr.Message, "not found") {
		t.Errorf("expected 404 APIError, got %v", err)
	}
}

func TestReadServerConfigRedactsSecrets(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	content := `
server_url: https://mesh.example.org
noise:
  private_key_path: /var/lib/headscale/noise_private.key
oidc:
  client_id: headscale
  client_secret: super-secret-value
prefixes:
  v4: 100.64.0.0/10
  v6: fd7a:115c:a1e0::/48
derp:
  server:
    enabled: true
    region_name: mesh.example.org
policy:
  mode: file
  path: /etc/headscale/policy.hujson
database:
  type: sqlite
`
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	sc, err := ReadServerConfig(path)
	if err != nil {
		t.Fatalf("ReadServerConfig: %v", err)
	}
	if sc.ServerURL != "https://mesh.example.org" || !sc.EmbeddedDERP || sc.PolicyMode != "file" {
		t.Fatalf("unexpected parsed summary: %+v", sc)
	}
	if strings.Contains(sc.RedactedYAML, "super-secret-value") {
		t.Errorf("client_secret was not redacted:\n%s", sc.RedactedYAML)
	}
	if !strings.Contains(sc.RedactedYAML, "/var/lib/headscale/noise_private.key") {
		t.Errorf("private_key_path should remain visible:\n%s", sc.RedactedYAML)
	}
}

func TestNodeExpiryAndExitHelpers(t *testing.T) {
	now := time.Date(2026, 12, 6, 20, 30, 0, 0, time.UTC)
	soon := Node{Expiry: now.Add(3 * 24 * time.Hour).Format(time.RFC3339)}
	if !soon.ExpiresWithin(now, 7*24*time.Hour) || soon.ExpiresWithin(now, 24*time.Hour) {
		t.Error("ExpiresWithin around three days")
	}
	expired := Node{Expiry: now.Add(-time.Hour).Format(time.RFC3339)}
	if expired.ExpiresWithin(now, 7*24*time.Hour) {
		t.Error("an expired node does not expire within a week")
	}
	if _, ok := (Node{Expiry: "0001-01-01T00:00:00Z"}).ExpiryTime(); ok {
		t.Error("the zero expiry is no expiry")
	}
	exit := Node{AvailableRoutes: []string{ExitRouteV4, ExitRouteV6}, ApprovedRoutes: []string{ExitRouteV6}}
	if !exit.IsExitNode() || !exit.OffersExitNode() || (Node{}).IsExitNode() {
		t.Error("exit node helpers")
	}
}

func TestReadServerConfigEphemeralTimeout(t *testing.T) {
	for _, tc := range []struct{ yaml, want string }{
		{"ephemeral_node_inactivity_timeout: 30m\n", "30m"},
		{"node:\n  ephemeral:\n    inactivity_timeout: 5m\n", "5m"},
	} {
		path := filepath.Join(t.TempDir(), "config.yaml")
		if err := os.WriteFile(path, []byte(tc.yaml), 0o600); err != nil {
			t.Fatal(err)
		}
		sc, err := ReadServerConfig(path)
		if err != nil || sc.EphemeralTimeout != tc.want {
			t.Errorf("%q: EphemeralTimeout %q, %v; want %q", tc.yaml, sc.EphemeralTimeout, err, tc.want)
		}
	}
}

func TestUsesAPIKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "api_key")
	if err := os.WriteFile(path, []byte("hskey-api-Xa81-secretpart\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := NewClient("http://headscale.test", path, time.Second)
	if !c.UsesAPIKey("hskey-api-Xa81") || c.UsesAPIKey("hskey-api-Other") || c.UsesAPIKey("") ||
		c.UsesAPIKey("hskey-api-Xa") || c.UsesAPIKey("hskey-api-Xa81-secret") {
		t.Error("UsesAPIKey")
	}
}
