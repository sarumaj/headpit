// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"git.ciepiela.org/dawid/headpit/internal/headscale"
)

// get fetches path as alice and returns the page.
func get(t *testing.T, srv *Server, path string) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("Remote-User", "alice")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d", path, rec.Code)
	}
	return rec.Body.String()
}

// postFollow posts form as alice from headpit's own origin and returns the page it leads to.
func postFollow(t *testing.T, srv *Server, path string, form url.Values) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Remote-User", "alice")
	req.Header.Set("Origin", "https://mesh.example.org")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST %s = %d: %s", path, rec.Code, rec.Body.String())
	}
	return get(t, srv, rec.Header().Get("Location"))
}

func liveJSON(t *testing.T, srv *Server) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal([]byte(get(t, srv, "/admin/api/live")), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestPendingPanelFragment(t *testing.T) {
	srv, _ := newTestServer(t, "file")

	ssh := get(t, srv, "/admin/api/pending?view=ssh")
	for _, want := range []string{
		`id="pending-panel"`, `data-view="ssh"`, `data-ids="hskey-authreq-abcd123456"`, `data-state="ok"`,
		"<strong>admin</strong>@<strong>web</strong>", "laptop-alice", "· alice",
		`aria-label="Approve admin@web from laptop-alice"`, `<time datetime="2026-12-06T20:28:00Z"`,
		`name="redirect" value="/admin/ssh"`,
	} {
		if !strings.Contains(ssh, want) {
			t.Errorf("ssh fragment lacks %q:\n%s", want, ssh)
		}
	}
	if strings.Contains(ssh, "<html") {
		t.Error("the fragment is a whole page")
	}

	overview := get(t, srv, "/admin/api/pending?view=overview")
	if !strings.Contains(overview, "1 SSH request waiting") || !strings.Contains(overview, `value="/admin/"`) {
		t.Errorf("overview fragment:\n%s", overview)
	}
	// The overview page holds the same panel, above the statistics.
	page := get(t, srv, "/admin/")
	if i, j := strings.Index(page, `id="pending-panel"`), strings.Index(page, `class="stats"`); i < 0 || i > j {
		t.Errorf("pending panel at %d, stats at %d", i, j)
	}
	if got := liveJSON(t, srv); got["pending_ids"] != "hskey-authreq-abcd123456" || got["pending_state"] != "ok" {
		t.Errorf("live = %v", got)
	}
}

func TestUnreadablePendingLogIsNoEmptyQueue(t *testing.T) {
	srv, _ := newTestServer(t, "file")
	if err := os.Remove(srv.cfg.SSH.PendingFile); err != nil {
		t.Fatal(err)
	}
	if got := liveJSON(t, srv); got["pending_state"] != "error" {
		t.Errorf("live state = %v, want error", got["pending_state"])
	}
	for _, path := range []string{"/admin/ssh", "/admin/api/pending?view=ssh"} {
		body := get(t, srv, path)
		if !strings.Contains(body, "Cannot read the pending requests") || strings.Contains(body, "No SSH requests waiting") {
			t.Errorf("%s with an unreadable log:\n%s", path, body)
		}
	}
	if body := get(t, srv, "/admin/"); !strings.Contains(body, "Cannot read the pending SSH requests") {
		t.Error("overview hides the unreadable log")
	}
}

func TestRootRequestShowsGrantAndConfirms(t *testing.T) {
	srv, _ := newTestServer(t, "file")
	if err := os.WriteFile(srv.cfg.SSH.PendingFile, []byte(
		"2026-12-06T20:29:00Z INF SSH check pending auth_id=hskey-authreq-root123456 dst_node_id=1 local_user=root src_node_id=2\n",
	), 0o644); err != nil {
		t.Fatal(err)
	}
	body := get(t, srv, "/admin/api/pending?view=ssh")
	for _, want := range []string{"root account", "No temporary root grant runs on web", "Approve ROOT on web for laptop-alice (alice)?"} {
		if !strings.Contains(body, want) {
			t.Errorf("root request lacks %q", want)
		}
	}
	rev := liveJSON(t, srv)["pending_rev"]
	if _, err := srv.grants.Grant("web", 30, "bob", srv.now()); err != nil {
		t.Fatal(err)
	}
	if after := liveJSON(t, srv)["pending_rev"]; after == rev || after == "" {
		t.Errorf("pending_rev %v did not change with the grant", after)
	}
	body = get(t, srv, "/admin/api/pending?view=ssh")
	if m := regexp.MustCompile(`data-rev="(\w+)"`).FindStringSubmatch(body); m == nil || m[1] != liveJSON(t, srv)["pending_rev"] {
		t.Errorf("panel rev %v differs from /api/live's", m)
	}
	if !strings.Contains(body, "root grant active</span> on web until") || !strings.Contains(body, "by bob") {
		t.Errorf("running grant not shown:\n%s", body)
	}
	page := postFollow(t, srv, "/admin/ssh/approve", url.Values{"id": {"hskey-authreq-root123456"}})
	for _, want := range []string{"Approved root@web from laptop-alice (alice).", `href="/admin/nodes/2#danger"`, "Revoke the root grant on web"} {
		if !strings.Contains(page, want) {
			t.Errorf("flash after the approval lacks %q", want)
		}
	}
}

func TestDecisionFlashNamesTheRequest(t *testing.T) {
	srv, _ := newTestServer(t, "file")
	page := postFollow(t, srv, "/admin/ssh/reject", url.Values{"id": {"hskey-authreq-abcd123456"}, "redirect": {"/admin/"}})
	if !strings.Contains(page, "Refused admin@web from laptop-alice (alice).") {
		t.Errorf("flash after refusing:\n%s", page)
	}
	if strings.Contains(get(t, srv, "/admin/api/pending?view=ssh"), "data-ids=\"hskey-authreq-abcd123456\"") {
		t.Error("the decided request still waits")
	}
}

func TestExpireNowNeedsTheTypedName(t *testing.T) {
	srv, fake := newTestServer(t, "file")
	page := get(t, srv, "/admin/nodes/1")
	if !strings.Contains(page, `id="danger"`) || !strings.Contains(page, `name="confirm"`) {
		t.Fatal("a tagged node's page lacks the typed confirmation in the danger zone")
	}
	page = postFollow(t, srv, "/admin/nodes/1/expire", url.Values{"mode": {"now"}, "confirm": {"wbe"}})
	if !strings.Contains(page, "Not expired: type the node&#39;s name (web) to confirm.") || fake.called("POST /api/v1/node/1/expire") {
		t.Fatalf("a wrong name expired it: calls %q", fake.calls)
	}
	page = postFollow(t, srv, "/admin/nodes/1/expire", url.Values{"mode": {"now"}, "confirm": {"web"}})
	if !strings.Contains(page, "Expired web") || !strings.Contains(page, "disable its expiry") || !fake.called("POST /api/v1/node/1/expire") {
		t.Errorf("typed name: calls %q", fake.calls)
	}
	page = postFollow(t, srv, "/admin/nodes/1/delete", url.Values{})
	if !strings.Contains(page, "Removed web from the mesh.") {
		t.Error("removal flash does not name the node")
	}
}

func TestKeyFormDefaultsPresetsAndErrors(t *testing.T) {
	srv, _ := newTestServer(t, "file")
	page := get(t, srv, "/admin/keys")
	if !strings.Contains(page, `<option value="24h" selected>`) || strings.Contains(page, `name="ephemeral" value="1" checked`) ||
		!strings.Contains(page, `<option value="1" selected>alice</option>`) {
		t.Error("default form is not a one-time, non-ephemeral key for a day for the person")
	}
	page = get(t, srv, "/admin/keys?preset=server")
	if !strings.Contains(page, `value="tag:server"`) || !strings.Contains(page, `name="reusable" value="1" checked`) {
		t.Error("server preset not filled in")
	}

	page = postFollow(t, srv, "/admin/keys/preauth/create", url.Values{
		"user": {"1"}, "expires_in": {"custom"}, "expires_custom": {"soon"}, "acl_tags": {"tag:x"}, "reusable": {"1"},
	})
	for _, want := range []string{
		"No key created", "1h, 24h, 7d or 2w", `value="soon"`, `value="tag:x"`,
		`name="reusable" value="1" checked`, `<option value="custom" selected>`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("after a bad lifetime the page lacks %q", want)
		}
	}

	page = postFollow(t, srv, "/admin/keys/preauth/create", url.Values{"user": {"1"}, "expires_in": {"custom"}})
	if !strings.Contains(page, "enter the custom lifetime") {
		t.Error("an empty custom lifetime made a key with the default lifetime")
	}

	page = postFollow(t, srv, "/admin/keys/preauth/create", url.Values{"user": {"1"}, "expires_in": {"7d"}})
	for _, want := range []string{
		"Created a one-time key (one device)", "Not ephemeral", "Valid until", "Copy this key now",
		"Tailscale server: https://mesh.example.org", `<option value="1" selected>alice</option>`,
		`<svg class="qr"`, `aria-label="QR code with the server address and the key"`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("after creating, the page lacks %q", want)
		}
	}
}

func TestParseExpiryDuration(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want time.Duration
	}{
		{"", 24 * time.Hour},
		{"30m", 30 * time.Minute},
		{"1h30m", 90 * time.Minute},
		{"7d", 7 * 24 * time.Hour},
		{"2w", 14 * 24 * time.Hour},
		{"3 days", 3 * 24 * time.Hour},
		{"1 Day", 24 * time.Hour},
		{"12 hours", 12 * time.Hour},
	} {
		got, err := parseExpiryDuration(tc.in, 24*time.Hour)
		if err != nil || got != tc.want {
			t.Errorf("parseExpiryDuration(%q) = %v, %v; want %v", tc.in, got, err, tc.want)
		}
	}
	// 30501w and 213504d overflow time.Duration into a few days when multiplied unchecked.
	for _, bad := range []string{"soon", "0d", "30s", "11000d", "-1h", "d", "30501w", "213504d", "99999999999999999999m"} {
		if _, err := parseExpiryDuration(bad, time.Hour); err == nil || !strings.Contains(err.Error(), "7d or 2w") {
			t.Errorf("parseExpiryDuration(%q) = %v, want the friendly error", bad, err)
		}
	}
}

func TestRoutesMessage(t *testing.T) {
	nas := headscale.Node{GivenName: "nas", ApprovedRoutes: []string{"192.168.1.0/24"}}
	for _, tc := range []struct {
		after []string
		want  string
	}{
		{[]string{"192.168.1.0/24", "0.0.0.0/0", "::/0"}, "Routes on nas: exit node: enabled."},
		{[]string{"10.0.0.0/8"}, "Routes on nas: approved 10.0.0.0/8; withdrawn 192.168.1.0/24."},
		{[]string{"192.168.1.0/24"}, "Routes on nas unchanged (1 approved)."},
	} {
		if got := routesMessage(nas, tc.after); got != tc.want {
			t.Errorf("routesMessage(%v) = %q, want %q", tc.after, got, tc.want)
		}
	}
	exit := headscale.Node{GivenName: "nas", ApprovedRoutes: []string{"0.0.0.0/0", "::/0"}}
	if got := routesMessage(exit, nil); got != "Routes on nas: exit node: disabled." {
		t.Errorf("disabling the exit node: %q", got)
	}
}

func TestTimeTag(t *testing.T) {
	now := time.Date(2026, 12, 6, 20, 30, 0, 0, time.UTC)
	at := now.Add(-3 * time.Minute)
	got := string(timeTag(at, "ago", now))
	if !strings.HasPrefix(got, `<time datetime="2026-12-06T20:27:00Z" data-t="ago" title="`) || !strings.HasSuffix(got, ">3m ago</time>") {
		t.Errorf("timeTag ago = %s", got)
	}
	if got := string(timeTag(now.Add(24*time.Minute), "left", now)); !strings.Contains(got, ">24m left<") {
		t.Errorf("timeTag left = %s", got)
	}
	if got := string(timeTag(at, "left", now)); !strings.Contains(got, ">ended<") {
		t.Errorf("an ended countdown = %s", got)
	}
	if got := string(timeTag(now.Add(time.Minute), "bogus", now)); !strings.Contains(got, `data-t="clock"`) {
		t.Errorf("an unknown mode = %s", got)
	}
	if got := string(timeTagString("0001-01-01T00:00:00Z", "ago", now, "never")); got != "never" {
		t.Errorf("zero time = %q", got)
	}
	if got := string(timeTagString("<b>", "ago", now, "never")); got != "&lt;b&gt;" {
		t.Errorf("not a time = %q", got)
	}
}
