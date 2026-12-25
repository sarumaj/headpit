// SPDX-License-Identifier: GPL-3.0-or-later

package policy

import (
	"slices"
	"strings"
	"testing"

	"git.ciepiela.org/dawid/headpit/internal/headscale"
)

const family = `// Family mesh policy
{
  "groups": {
    "group:admins": ["dawid@"],
    "group:family": ["dawid@", "anna@"], /* everyone */
  },
  "hosts": {"home-lan": "192.168.1.0/24"},
  "acls": [
    // "Comments" with quotes and // slashes in strings stay strings:
    {"action": "accept", "src": ["group:family"], "dst": ["tag:server:443,445", "home-lan:*"]},
    {"action": "accept", "src": ["group:admins"], "dst": ["*:*"]},
    {"action": "accept", "src": ["autogroup:member"], "dst": ["autogroup:self:*"]},
    {"action": "accept", "src": ["group:family"], "dst": ["autogroup:internet:*"]},
  ],
  "ssh": [
    {"action": "check", "checkPeriod": "12h", "src": ["group:admins"], "dst": ["tag:server"], "users": ["autogroup:nonroot", "root"]},
    {"action": "accept", "src": ["autogroup:member"], "dst": ["autogroup:self"], "users": ["autogroup:nonroot"]},
  ],
  "grants": [{"src": ["*"], "dst": ["*"], "ip": ["*"]}],
}
`

func nodes() []headscale.Node {
	return []headscale.Node{
		{ID: "1", GivenName: "nas", Tags: []string{"tag:server"}, IPAddresses: []string{"100.64.0.1"}},
		{ID: "2", GivenName: "laptop", User: &headscale.User{Name: "anna"}, IPAddresses: []string{"100.64.0.2"}},
		{ID: "3", GivenName: "router", User: &headscale.User{Name: "dawid"}, IPAddresses: []string{"192.168.1.1"}},
	}
}

func TestParseHuJSON(t *testing.T) {
	p, err := Parse(family)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.ACLs) != 4 || len(p.SSH) != 2 || len(p.Groups["group:family"]) != 2 || p.Hosts["home-lan"] != "192.168.1.0/24" {
		t.Errorf("parsed %+v", p)
	}
	for _, bad := range []string{`{"acls": [`, `{"a": "no end}`, `{/* open`} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("Parse(%q) accepted", bad)
		}
	}
	if p, err := Parse(`{"groups": {"group:x": ["a//b@", "c/*d@"]}}`); err != nil || p.Groups["group:x"][1] != "c/*d@" {
		t.Errorf("comment markers inside strings: %v %v", p, err)
	}
}

func TestSummarize(t *testing.T) {
	p, err := Parse(family)
	if err != nil {
		t.Fatal(err)
	}
	s := Summarize(p, nodes())
	if s.Grants != 1 || len(s.Groups) != 2 || s.Groups[0].Name != "group:admins" {
		t.Errorf("groups/grants: %+v", s)
	}
	r := s.Rules[0]
	if r.Who[0] != "group:family (dawid@, anna@)" || r.Reach[0] != "tag:server (nas) · ports 443, 445" ||
		r.Reach[1] != "home-lan (192.168.1.0/24)" {
		t.Errorf("first rule: %+v", r)
	}
	if s.Rules[1].Reach[0] != "every device and route" || s.Rules[3].Reach[0] != "the internet, through an exit node" {
		t.Errorf("rules: %+v", s.Rules)
	}
	ssh := s.SSH[0]
	if !ssh.Check || ssh.Period != "12h" || ssh.To[0] != "tag:server (nas)" ||
		!slices.Equal(ssh.Accounts, []string{"any account but root", "root"}) {
		t.Errorf("ssh: %+v", ssh)
	}

	by := map[string][]Reacher{}
	for _, n := range s.Nodes {
		by[n.Node.GivenName] = n.By
	}
	want := map[string][]string{
		"nas":    {"group:family (dawid@, anna@) · ports 443, 445", "group:admins (dawid@) · all ports"},
		"laptop": {"group:admins (dawid@) · all ports", "anna's own devices · all ports"},
		"router": {"group:family (dawid@, anna@) · all ports", "group:admins (dawid@) · all ports", "dawid's own devices · all ports"},
	}
	for node, wants := range want {
		var got []string
		for _, r := range by[node] {
			got = append(got, r.Who+" · "+r.Ports)
		}
		if !slices.Equal(got, wants) {
			t.Errorf("who reaches %s:\n got %q\nwant %q", node, got, wants)
		}
	}
}

func TestSplitDst(t *testing.T) {
	for in, want := range map[string]string{
		"tag:server:443,445": "tag:server|443,445",
		"*:*":                "*|*",
		"10.0.0.0/8:22":      "10.0.0.0/8|22",
		"tag:server":         "tag:server|*",
		"home-lan:1000-2000": "home-lan|1000-2000",
	} {
		target, ports := splitDst(in)
		if got := target + "|" + ports; got != want {
			t.Errorf("splitDst(%q) = %q, want %q", in, got, want)
		}
	}
	if !strings.Contains(portsText("80"), "port 80") {
		t.Error("one port")
	}
}

func TestSummarizeEdgeCases(t *testing.T) {
	// No acls and no grants: Headscale allows everything; an empty acls list allows nothing.
	if p, _ := Parse(`{"groups": {}}`); !Summarize(p, nodes()).AllowAll {
		t.Error("a policy without acls is not allow-all")
	}
	if p, _ := Parse(`{"acls": []}`); Summarize(p, nodes()).AllowAll {
		t.Error("an empty acls list is allow-all")
	}
	if p, _ := Parse(`{"grants": [{}]}`); Summarize(p, nodes()).AllowAll {
		t.Error("a grants-only policy is allow-all")
	}

	// autogroup:self reaches only the owners the source includes.
	p, err := Parse(`{"groups": {"group:admins": ["dawid@"]},
	  "acls": [{"action": "accept", "src": ["group:admins"], "dst": ["autogroup:self:22"]},
	           {"action": "accept", "proto": "udp", "src": ["anna@example.org"], "dst": ["tag:server:53"]},
	           {"action": "accept", "src": ["anna@example.org"], "dst": ["tag:server:53"]}]}`)
	if err != nil {
		t.Fatal(err)
	}
	ns := nodes()
	ns[1].User.Email = "anna@example.org"
	s := Summarize(p, ns)
	for _, n := range s.Nodes {
		switch n.Node.GivenName {
		case "laptop": // anna's: not in group:admins
			if len(n.By) != 0 {
				t.Errorf("anna's laptop reachable by %+v", n.By)
			}
		case "router": // dawid's
			if len(n.By) != 1 || n.By[0].Who != "dawid's own devices" || n.By[0].Ports != "port 22" {
				t.Errorf("dawid's router: %+v", n.By)
			}
		case "nas": // anna by mail address, udp and any protocol kept apart
			if len(n.By) != 2 || n.By[0].Proto != "udp" || n.By[1].Proto != "" {
				t.Errorf("nas: %+v", n.By)
			}
		}
	}

	// Unknown devices: tags are not expanded to "none now", no device is listed.
	s = Summarize(p, nil)
	if !s.NodesUnknown || len(s.Nodes) != 0 || p.describe("tag:server", nil, false) != "tag:server" {
		t.Errorf("unknown devices: %+v", s)
	}

	for _, bad := range []string{`{"acls": [,]}`, `{,}`, `{"a": 1,, "b": 2}`} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("Parse(%q) accepted a comma without a value", bad)
		}
	}
}
