// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestNeedsAttention(t *testing.T) {
	srv, fake := newTestServer(t, "file")
	// headpit's own API key (hskey-api-test) does not expire and no node does: nothing to list.
	if strings.Contains(get(t, srv, "/admin/"), "Needs attention") {
		t.Error("attention list without anything to attend to")
	}
	now := srv.now()
	for _, tc := range []struct {
		expiry time.Duration
		want   string
	}{
		{-time.Hour, "is out of the mesh: its key expired"},
		{-time.Hour, `href="/admin/keys?preset=family&amp;user=1#create">Send a new key`},
		{48 * time.Hour, "must sign in again: its key expires"},
		{30 * 24 * time.Hour, ""},
	} {
		fake.laptopExpiry = now.Add(tc.expiry).Format(time.RFC3339)
		page := get(t, srv, "/admin/")
		if tc.want == "" && strings.Contains(page, "Needs attention") {
			t.Errorf("expiry in %v: listed", tc.expiry)
		}
		if tc.want != "" && !strings.Contains(page, tc.want) {
			t.Errorf("expiry in %v: page lacks %q", tc.expiry, tc.want)
		}
	}
}

func TestAttentionSaysWhatItCouldNotCheck(t *testing.T) {
	srv, fake := newTestServer(t, "file")
	fake.failKeys = true
	page := get(t, srv, "/admin/")
	if !strings.Contains(page, "Could not check the pre-auth keys: this list may miss some.") {
		t.Error("a failed key list leaves no trace in Needs attention")
	}
	if page := get(t, srv, "/admin/keys"); !strings.Contains(page, "The pre-auth keys could not be loaded") ||
		strings.Contains(page, "No pre-auth keys yet") {
		t.Error("a failed key list reads as an empty one")
	}
}

func TestOverviewConnectGuideFolds(t *testing.T) {
	srv, _ := newTestServer(t, "file")
	page := get(t, srv, "/admin/")
	if !strings.Contains(page, `<details class="panel connect" id="connect" >`) {
		t.Error("with devices the connection guide is not folded")
	}
}

func TestNodesFiltersSortAndEmptyStates(t *testing.T) {
	srv, _ := newTestServer(t, "file")
	page := get(t, srv, "/admin/nodes?filter=exit")
	if !strings.Contains(page, `aria-current="true">Exit nodes</a>`) || strings.Contains(page, ">laptop-alice<") {
		t.Error("exit node filter")
	}
	page = get(t, srv, "/admin/nodes?q=nothing-like-this")
	if !strings.Contains(page, "<span data-node-count>0</span> of 2") ||
		!strings.Contains(page, `No nodes match “<span data-node-query>nothing-like-this</span>”`) ||
		!strings.Contains(page, `<tr hidden data-node-row="web`) || !strings.Contains(page, `name="q" placeholder`) {
		t.Error("an empty search: count, message, the other nodes hidden but there for the live filter, a search form")
	}
	page = get(t, srv, "/admin/nodes?sort=expiry")
	if !strings.Contains(page, `sort=expiry" aria-current="true"`) {
		t.Error("sorting by expiry not marked")
	}
	if !strings.Contains(page, `class="table-wrap stack"`) || !strings.Contains(page, `data-label="Status"><span class="badge ok">online</span>`) {
		t.Error("the list is no card layout on a phone, or the status is no word")
	}
	if !strings.Contains(get(t, srv, "/admin/users"), `href="/admin/nodes?q=alice"`) {
		t.Error("a user's node count does not link to their nodes")
	}
}

func TestUserOwnedNodeHidesTagsBehindConversion(t *testing.T) {
	srv, _ := newTestServer(t, "file")
	page := get(t, srv, "/admin/nodes/1")
	if !strings.Contains(page, `name="tags" value="tag:server"`) || strings.Contains(page, "Convert to a tagged device") {
		t.Error("a tagged node edits its tags directly")
	}
	if !strings.Contains(page, `<code>web.`) && !strings.Contains(page, "Its address in MagicDNS") {
		t.Error("rename hint missing")
	}
}

func TestFormsNeedingUsersAreDisabledWhenTheyFail(t *testing.T) {
	srv, fake := newTestServer(t, "file")
	fake.failUsers = true
	for _, path := range []string{"/admin/", "/admin/nodes", "/admin/keys"} {
		page := get(t, srv, path)
		if !strings.Contains(page, `<fieldset class="plain`) || !strings.Contains(page, "disabled>") ||
			!strings.Contains(page, "The user list could not be loaded") {
			t.Errorf("%s: the form needing users is not disabled", path)
		}
	}
	if page := get(t, srv, "/admin/nodes?q=nothing-like-this"); strings.Contains(page, "The nodes could not be loaded") ||
		!strings.Contains(page, "No nodes match") {
		t.Error("a failed user list makes an empty search read as failed nodes")
	}
	if page := get(t, srv, "/admin/users"); !strings.Contains(page, "The users could not be loaded") || strings.Contains(page, "No users yet") {
		t.Error("a failed user list reads as an empty one")
	}
}

func TestKeysMarkHeadpitsOwnAPIKeyAndPresetUser(t *testing.T) {
	srv, _ := newTestServer(t, "file")
	page := get(t, srv, "/admin/keys?preset=family&user=1")
	if !strings.Contains(page, "headpit's own</span>") {
		t.Error("headpit's own API key is not marked")
	}
	if !strings.Contains(page, `<option value="1" selected>alice</option>`) {
		t.Error("user from the link not chosen")
	}
}

func TestSettingsReadsTopLevelEphemeralTimeout(t *testing.T) {
	srv, _ := newTestServer(t, "file")
	if err := os.WriteFile(srv.cfg.Headscale.ConfigFile, []byte(
		"server_url: https://mesh.example.org\nephemeral_node_inactivity_timeout: 30m\npolicy:\n  mode: file\n",
	), 0o644); err != nil {
		t.Fatal(err)
	}
	if page := get(t, srv, "/admin/settings"); !strings.Contains(page, "ephemeral timeout <code>30m</code>") {
		t.Error("top-level ephemeral_node_inactivity_timeout not shown")
	}
}
