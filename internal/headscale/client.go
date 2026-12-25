// SPDX-License-Identifier: GPL-3.0-or-later

// Package headscale provides a typed HTTP client for Headscale's v1 REST API and a read-only
// inspector for Headscale's configuration file.
package headscale

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

// APIError represents an error response returned by Headscale's REST API.
type APIError struct {
	StatusCode int
	Message    string
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("headscale API (%d): %s", e.StatusCode, e.Message)
	}
	return fmt.Sprintf("headscale API (%d)", e.StatusCode)
}

// HealthResponse matches v1HealthResponse.
type HealthResponse struct {
	DatabaseConnectivity bool `json:"databaseConnectivity"`
}

// User matches v1User.
type User struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	DisplayName   string `json:"displayName"`
	Email         string `json:"email"`
	Provider      string `json:"provider"`
	ProviderID    string `json:"providerId"`
	ProfilePicURL string `json:"profilePicUrl"`
	CreatedAt     string `json:"createdAt"`
}

// CreateUserRequest matches v1CreateUserRequest.
type CreateUserRequest struct {
	Name        string `json:"name"`
	DisplayName string `json:"displayName,omitempty"`
	Email       string `json:"email,omitempty"`
}

// PreAuthKey matches v1PreAuthKey.
type PreAuthKey struct {
	User       *User    `json:"user"`
	ID         string   `json:"id"`
	Key        string   `json:"key"`
	Reusable   bool     `json:"reusable"`
	Ephemeral  bool     `json:"ephemeral"`
	Used       bool     `json:"used"`
	Expiration string   `json:"expiration"`
	CreatedAt  string   `json:"createdAt"`
	ACLTags    []string `json:"aclTags"`
}

// IsExpired reports whether the key's expiration timestamp is in the past.
func (k PreAuthKey) IsExpired(now time.Time) bool {
	if k.Expiration == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339Nano, k.Expiration)
	if err != nil {
		return false
	}
	return !t.After(now)
}

// Usable reports whether a device can still join with the key: not expired, and either
// reusable or not used yet.
func (k PreAuthKey) Usable(now time.Time) bool {
	return !k.IsExpired(now) && (k.Reusable || !k.Used)
}

// MaskedKey returns a safe preview of the key for listings.
func (k PreAuthKey) MaskedKey() string {
	if len(k.Key) <= 18 {
		return k.Key
	}
	return k.Key[:18] + "…"
}

// CreatePreAuthKeyRequest matches v1CreatePreAuthKeyRequest (user is uint64 encoded as string).
type CreatePreAuthKeyRequest struct {
	User       string   `json:"user,omitempty"`
	Reusable   bool     `json:"reusable"`
	Ephemeral  bool     `json:"ephemeral"`
	Expiration string   `json:"expiration"`
	ACLTags    []string `json:"aclTags,omitempty"`
}

// APIKey matches v1ApiKey.
type APIKey struct {
	ID         string `json:"id"`
	Prefix     string `json:"prefix"`
	Expiration string `json:"expiration"`
	CreatedAt  string `json:"createdAt"`
	LastSeen   string `json:"lastSeen"`
}

// IsExpired reports whether the API key is expired.
func (k APIKey) IsExpired(now time.Time) bool {
	if k.Expiration == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339Nano, k.Expiration)
	if err != nil {
		return false
	}
	return !t.After(now)
}

// ExpiresSoon reports whether the API key expires within the given window.
func (k APIKey) ExpiresSoon(now time.Time, window time.Duration) bool {
	if k.Expiration == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339Nano, k.Expiration)
	if err != nil {
		return false
	}
	return t.After(now) && t.Before(now.Add(window))
}

// Node matches v1Node.
type Node struct {
	ID              string      `json:"id"`
	MachineKey      string      `json:"machineKey"`
	NodeKey         string      `json:"nodeKey"`
	DiscoKey        string      `json:"discoKey"`
	IPAddresses     []string    `json:"ipAddresses"`
	Name            string      `json:"name"`
	GivenName       string      `json:"givenName"`
	User            *User       `json:"user"`
	LastSeen        string      `json:"lastSeen"`
	Expiry          string      `json:"expiry"`
	PreAuthKey      *PreAuthKey `json:"preAuthKey"`
	CreatedAt       string      `json:"createdAt"`
	RegisterMethod  string      `json:"registerMethod"`
	Online          bool        `json:"online"`
	ApprovedRoutes  []string    `json:"approvedRoutes"`
	AvailableRoutes []string    `json:"availableRoutes"`
	SubnetRoutes    []string    `json:"subnetRoutes"`
	Tags            []string    `json:"tags"`
}

// DisplayName returns the node's preferred human-readable name.
func (n Node) DisplayName() string {
	if n.GivenName != "" {
		return n.GivenName
	}
	if n.Name != "" {
		return n.Name
	}
	return n.ID
}

// PendingRoutes returns advertised routes not yet approved.
func (n Node) PendingRoutes() []string {
	var out []string
	for _, r := range n.AvailableRoutes {
		if !slices.Contains(n.ApprovedRoutes, r) {
			out = append(out, r)
		}
	}
	return out
}

// Exit routes: a device offers itself as an exit node with both, and Tailscale uses it only with both.
const (
	ExitRouteV4 = "0.0.0.0/0"
	ExitRouteV6 = "::/0"
)

// IsExitRoute reports whether route is one of the two exit routes.
func IsExitRoute(route string) bool {
	return route == ExitRouteV4 || route == ExitRouteV6
}

// CountRoutes counts routes as people see them: the two exit routes are one exit node.
func CountRoutes(routes []string) int {
	n, exit := 0, false
	for _, r := range routes {
		if IsExitRoute(r) {
			exit = true
			continue
		}
		n++
	}
	if exit {
		n++
	}
	return n
}

// IsTagged reports whether the node belongs to its tags rather than to a person (Headscale
// then names its user tagged-devices).
func (n Node) IsTagged() bool {
	return len(n.Tags) > 0
}

// IsServer reports whether the node carries tag:server.
func (n Node) IsServer() bool {
	return slices.Contains(n.Tags, "tag:server")
}

// IsEphemeral reports whether the node joined using an ephemeral pre-auth key.
func (n Node) IsEphemeral() bool {
	return n.PreAuthKey != nil && n.PreAuthKey.Ephemeral
}

// IsExpired reports whether the node has a non-zero expiry in the past.
func (n Node) IsExpired(now time.Time) bool {
	if n.Expiry == "" || strings.HasPrefix(n.Expiry, "0001-01-01") {
		return false
	}
	t, err := time.Parse(time.RFC3339Nano, n.Expiry)
	if err != nil {
		return false
	}
	return !t.After(now)
}

// HasExpiry reports whether the node has a finite expiry configured.
func (n Node) HasExpiry() bool {
	return n.Expiry != "" && !strings.HasPrefix(n.Expiry, "0001-01-01")
}

// ExpiryTime returns when the node's key expires; ok is false when it never does.
func (n Node) ExpiryTime() (t time.Time, ok bool) {
	if !n.HasExpiry() {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, n.Expiry)
	return t, err == nil
}

// ExpiresWithin reports whether the node's key is still valid but expires within d.
func (n Node) ExpiresWithin(now time.Time, d time.Duration) bool {
	t, ok := n.ExpiryTime()
	return ok && t.After(now) && !t.After(now.Add(d))
}

// IsExitNode reports whether the node is an approved exit node.
func (n Node) IsExitNode() bool {
	return slices.Contains(n.ApprovedRoutes, ExitRouteV4) || slices.Contains(n.ApprovedRoutes, ExitRouteV6)
}

// OffersExitNode reports whether the node advertises itself as an exit node.
func (n Node) OffersExitNode() bool {
	return slices.Contains(n.AvailableRoutes, ExitRouteV4) || slices.Contains(n.AvailableRoutes, ExitRouteV6)
}

// Policy matches v1GetPolicyResponse / v1SetPolicyResponse.
type Policy struct {
	Policy    string `json:"policy"`
	UpdatedAt string `json:"updatedAt"`
}

// Client communicates with Headscale's REST API using a bearer API key read from disk.
type Client struct {
	baseURL    string
	apiKeyFile string
	httpClient *http.Client

	keyMu    sync.RWMutex
	keyVal   string
	keyMtime time.Time
}

// NewClient constructs a Headscale REST client.
func NewClient(baseURL, apiKeyFile string, timeout time.Duration) *Client {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return NewClientWithHTTP(baseURL, apiKeyFile, &http.Client{Timeout: timeout})
}

// NewClientWithHTTP constructs a Headscale REST client with a custom *http.Client.
func NewClientWithHTTP(baseURL, apiKeyFile string, httpClient *http.Client) *Client {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 10 * time.Second}
	}
	return &Client{
		baseURL:    strings.TrimRight(baseURL, "/"),
		apiKeyFile: apiKeyFile,
		httpClient: httpClient,
	}
}

func (c *Client) apiKey() (string, error) {
	info, err := os.Stat(c.apiKeyFile)
	if err != nil {
		return "", fmt.Errorf("stat API key file: %w", err)
	}
	c.keyMu.RLock()
	if c.keyVal != "" && info.ModTime().Equal(c.keyMtime) {
		val := c.keyVal
		c.keyMu.RUnlock()
		return val, nil
	}
	c.keyMu.RUnlock()

	raw, err := os.ReadFile(c.apiKeyFile)
	if err != nil {
		return "", fmt.Errorf("read API key file: %w", err)
	}
	key := strings.TrimSpace(string(raw))
	if key == "" {
		return "", errors.New("API key file is empty")
	}
	c.keyMu.Lock()
	c.keyVal = key
	c.keyMtime = info.ModTime()
	c.keyMu.Unlock()
	return key, nil
}

// UsesAPIKey reports whether the API key with this prefix is the one the client uses, so a
// page can warn before it expires; the key itself stays inside the client.
func (c *Client) UsesAPIKey(prefix string) bool {
	key, err := c.apiKey()
	// The prefix ends where the secret begins: at "-" (hskey-api-<prefix>-<secret>) or "."
	// (older <prefix>.<secret>), so a shorter prefix of another key does not count.
	return err == nil && prefix != "" &&
		(key == prefix || strings.HasPrefix(key, prefix+"-") || strings.HasPrefix(key, prefix+"."))
}

func (c *Client) do(ctx context.Context, method, path string, reqBody, respBody any) error {
	key, err := c.apiKey()
	if err != nil {
		return err
	}
	var bodyReader io.Reader
	if reqBody != nil {
		b, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("encode request: %w", err)
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("contact headscale: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return fmt.Errorf("read headscale response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var rpc struct {
			Message string `json:"message"`
		}
		msg := strings.TrimSpace(string(data))
		if json.Unmarshal(data, &rpc) == nil && rpc.Message != "" {
			msg = rpc.Message
		}
		return &APIError{StatusCode: resp.StatusCode, Message: msg}
	}
	if respBody != nil && len(bytes.TrimSpace(data)) > 0 {
		if err := json.Unmarshal(data, respBody); err != nil {
			return fmt.Errorf("decode headscale response: %w", err)
		}
	}
	return nil
}

// Health queries /api/v1/health.
func (c *Client) Health(ctx context.Context) (HealthResponse, error) {
	var out HealthResponse
	err := c.do(ctx, http.MethodGet, "/api/v1/health", nil, &out)
	return out, err
}

// ListNodes returns all nodes, optionally filtered by username.
func (c *Client) ListNodes(ctx context.Context, user string) ([]Node, error) {
	path := "/api/v1/node"
	if user != "" {
		path += "?user=" + url.QueryEscape(user)
	}
	var out struct {
		Nodes []Node `json:"nodes"`
	}
	if err := c.do(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return out.Nodes, nil
}

// GetNode fetches a single node by ID.
func (c *Client) GetNode(ctx context.Context, id string) (Node, error) {
	var out struct {
		Node Node `json:"node"`
	}
	err := c.do(ctx, http.MethodGet, "/api/v1/node/"+url.PathEscape(id), nil, &out)
	return out.Node, err
}

// RegisterNode registers a device using a machine/node key.
func (c *Client) RegisterNode(ctx context.Context, user, key string) (Node, error) {
	q := url.Values{}
	q.Set("user", user)
	q.Set("key", key)
	var out struct {
		Node Node `json:"node"`
	}
	err := c.do(ctx, http.MethodPost, "/api/v1/node/register?"+q.Encode(), nil, &out)
	return out.Node, err
}

// AuthRegister completes a web/auth registration request (hskey-authreq-...).
func (c *Client) AuthRegister(ctx context.Context, user, authID string) (Node, error) {
	var out struct {
		Node Node `json:"node"`
	}
	body := map[string]string{"user": user, "authId": authID}
	err := c.do(ctx, http.MethodPost, "/api/v1/auth/register", body, &out)
	return out.Node, err
}

// DeleteNode deletes a node by ID.
func (c *Client) DeleteNode(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodDelete, "/api/v1/node/"+url.PathEscape(id), nil, nil)
}

// RenameNode changes a node's givenName.
func (c *Client) RenameNode(ctx context.Context, id, newName string) (Node, error) {
	var out struct {
		Node Node `json:"node"`
	}
	path := fmt.Sprintf("/api/v1/node/%s/rename/%s", url.PathEscape(id), url.PathEscape(newName))
	err := c.do(ctx, http.MethodPost, path, nil, &out)
	return out.Node, err
}

// SetNodeTags replaces a node's ACL tags.
func (c *Client) SetNodeTags(ctx context.Context, id string, tags []string) (Node, error) {
	if tags == nil {
		tags = []string{}
	}
	var out struct {
		Node Node `json:"node"`
	}
	path := fmt.Sprintf("/api/v1/node/%s/tags", url.PathEscape(id))
	err := c.do(ctx, http.MethodPost, path, map[string][]string{"tags": tags}, &out)
	return out.Node, err
}

// SetApprovedRoutes replaces a node's approved subnet/exit routes.
func (c *Client) SetApprovedRoutes(ctx context.Context, id string, routes []string) (Node, error) {
	if routes == nil {
		routes = []string{}
	}
	var out struct {
		Node Node `json:"node"`
	}
	path := fmt.Sprintf("/api/v1/node/%s/approve_routes", url.PathEscape(id))
	err := c.do(ctx, http.MethodPost, path, map[string][]string{"routes": routes}, &out)
	return out.Node, err
}

// ExpireNode expires a node immediately, sets a new expiry, or disables expiry.
func (c *Client) ExpireNode(ctx context.Context, id string, expiry *time.Time, disableExpiry bool) (Node, error) {
	q := url.Values{}
	if disableExpiry {
		q.Set("disableExpiry", "true")
	} else if expiry != nil {
		q.Set("expiry", expiry.UTC().Format(time.RFC3339))
	}
	path := fmt.Sprintf("/api/v1/node/%s/expire", url.PathEscape(id))
	if encoded := q.Encode(); encoded != "" {
		path += "?" + encoded
	}
	var out struct {
		Node Node `json:"node"`
	}
	err := c.do(ctx, http.MethodPost, path, nil, &out)
	return out.Node, err
}

// BackfillNodeIPs triggers IP backfill across nodes.
func (c *Client) BackfillNodeIPs(ctx context.Context) ([]string, error) {
	var out struct {
		Changes []string `json:"changes"`
	}
	err := c.do(ctx, http.MethodPost, "/api/v1/node/backfillips?confirmed=true", nil, &out)
	return out.Changes, err
}

// AuthApprove approves a pending Tailscale SSH or auth request.
func (c *Client) AuthApprove(ctx context.Context, authID string) error {
	return c.do(ctx, http.MethodPost, "/api/v1/auth/approve", map[string]string{"authId": authID}, nil)
}

// AuthReject rejects a pending Tailscale SSH or auth request.
func (c *Client) AuthReject(ctx context.Context, authID string) error {
	return c.do(ctx, http.MethodPost, "/api/v1/auth/reject", map[string]string{"authId": authID}, nil)
}

// ListUsers returns all users.
func (c *Client) ListUsers(ctx context.Context) ([]User, error) {
	var out struct {
		Users []User `json:"users"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/v1/user", nil, &out); err != nil {
		return nil, err
	}
	return out.Users, nil
}

// CreateUser creates a new user.
func (c *Client) CreateUser(ctx context.Context, req CreateUserRequest) (User, error) {
	var out struct {
		User User `json:"user"`
	}
	err := c.do(ctx, http.MethodPost, "/api/v1/user", req, &out)
	return out.User, err
}

// RenameUser renames a user by ID.
func (c *Client) RenameUser(ctx context.Context, id, newName string) (User, error) {
	var out struct {
		User User `json:"user"`
	}
	path := fmt.Sprintf("/api/v1/user/%s/rename/%s", url.PathEscape(id), url.PathEscape(newName))
	err := c.do(ctx, http.MethodPost, path, nil, &out)
	return out.User, err
}

// DeleteUser deletes a user by ID.
func (c *Client) DeleteUser(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodDelete, "/api/v1/user/"+url.PathEscape(id), nil, nil)
}

// ListPreAuthKeys lists all pre-auth keys.
func (c *Client) ListPreAuthKeys(ctx context.Context) ([]PreAuthKey, error) {
	var out struct {
		PreAuthKeys []PreAuthKey `json:"preAuthKeys"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/v1/preauthkey", nil, &out); err != nil {
		return nil, err
	}
	return out.PreAuthKeys, nil
}

// CreatePreAuthKey creates a new pre-auth key.
func (c *Client) CreatePreAuthKey(ctx context.Context, req CreatePreAuthKeyRequest) (PreAuthKey, error) {
	var out struct {
		PreAuthKey PreAuthKey `json:"preAuthKey"`
	}
	err := c.do(ctx, http.MethodPost, "/api/v1/preauthkey", req, &out)
	return out.PreAuthKey, err
}

// ExpirePreAuthKey expires a pre-auth key by ID.
func (c *Client) ExpirePreAuthKey(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodPost, "/api/v1/preauthkey/expire", map[string]string{"id": id}, nil)
}

// DeletePreAuthKey deletes a pre-auth key by ID.
func (c *Client) DeletePreAuthKey(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodDelete, "/api/v1/preauthkey?id="+url.QueryEscape(id), nil, nil)
}

// ListAPIKeys lists all API keys.
func (c *Client) ListAPIKeys(ctx context.Context) ([]APIKey, error) {
	var out struct {
		APIKeys []APIKey `json:"apiKeys"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/v1/apikey", nil, &out); err != nil {
		return nil, err
	}
	return out.APIKeys, nil
}

// CreateAPIKey creates a new API key and returns the secret value once.
func (c *Client) CreateAPIKey(ctx context.Context, expiration time.Time) (string, error) {
	var out struct {
		APIKey string `json:"apiKey"`
	}
	body := map[string]string{"expiration": expiration.UTC().Format(time.RFC3339)}
	err := c.do(ctx, http.MethodPost, "/api/v1/apikey", body, &out)
	return out.APIKey, err
}

// ExpireAPIKey expires an API key by prefix.
func (c *Client) ExpireAPIKey(ctx context.Context, prefix string) error {
	return c.do(ctx, http.MethodPost, "/api/v1/apikey/expire", map[string]string{"prefix": prefix}, nil)
}

// DeleteAPIKey deletes an API key by prefix.
func (c *Client) DeleteAPIKey(ctx context.Context, prefix string) error {
	return c.do(ctx, http.MethodDelete, "/api/v1/apikey/"+url.PathEscape(prefix), nil, nil)
}

// GetPolicy reads the active policy from Headscale's API.
func (c *Client) GetPolicy(ctx context.Context) (Policy, error) {
	var out Policy
	err := c.do(ctx, http.MethodGet, "/api/v1/policy", nil, &out)
	return out, err
}

// SetPolicy updates the policy in database mode.
func (c *Client) SetPolicy(ctx context.Context, policy string) (Policy, error) {
	var out Policy
	err := c.do(ctx, http.MethodPut, "/api/v1/policy", map[string]string{"policy": policy}, &out)
	return out, err
}

// CheckPolicy validates a policy document against Headscale without applying it.
func (c *Client) CheckPolicy(ctx context.Context, policy string) error {
	return c.do(ctx, http.MethodPost, "/api/v1/policy/check", map[string]string{"policy": policy}, nil)
}
