// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"strings"
	"testing"
)

func TestPolicyPageSummary(t *testing.T) {
	srv, fake := newTestServer(t, "file")
	pol := `{
  // a comment
  "groups": {"group:admins": ["alice@"]},
  "acls": [{"action": "accept", "src": ["group:admins"], "dst": ["tag:server:22"]},],
  "ssh": [{"action": "check", "checkPeriod": "1h", "src": ["group:admins"], "dst": ["tag:server"], "users": ["root"]}],
}`
	fake.policy = pol
	page := get(t, srv, "/admin/policy")
	for _, want := range []string{
		"Who may reach what", "group:admins (alice@)", "tag:server (web) · port 22",
		"with a check", "approved again after 1h", "Who can reach each device",
		"<summary>The policy as written (HuJSON)</summary>",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("policy page lacks %q", want)
		}
	}
	fake.policy = `{"acls": [`
	if page := get(t, srv, "/admin/policy"); !strings.Contains(page, "could not read the policy to summarize it") {
		t.Error("an unreadable policy is not said")
	}
}
