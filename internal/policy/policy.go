// SPDX-License-Identifier: GPL-3.0-or-later

// Package policy reads a Headscale policy (HuJSON) and says in plain words what it allows:
// its access rules, its SSH rules, its groups, and for each device who may reach it.
package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"git.ciepiela.org/dawid/headpit/internal/headscale"
)

// Policy is the part of a Headscale policy the summary reads.
type Policy struct {
	Groups    map[string][]string `json:"groups"`
	TagOwners map[string][]string `json:"tagOwners"`
	Hosts     map[string]string   `json:"hosts"`
	ACLs      []ACL               `json:"acls"`
	SSH       []SSHRule           `json:"ssh"`
	// Grants are only counted: the summary does not explain them.
	Grants []json.RawMessage `json:"grants"`
}

// ACL is one access rule: the sources may reach the destinations ("target:ports").
type ACL struct {
	Action string   `json:"action"`
	Src    []string `json:"src"`
	Dst    []string `json:"dst"`
	Proto  string   `json:"proto"`
}

// SSHRule is one Tailscale SSH rule.
type SSHRule struct {
	Action      string   `json:"action"`
	Src         []string `json:"src"`
	Dst         []string `json:"dst"`
	Users       []string `json:"users"`
	CheckPeriod string   `json:"checkPeriod"`
}

// Parse reads a policy in HuJSON: JSON with comments and trailing commas.
func Parse(text string) (Policy, error) {
	var p Policy
	std, err := standardize(text)
	if err != nil {
		return p, err
	}
	if err := json.Unmarshal(std, &p); err != nil {
		return p, fmt.Errorf("read the policy: %w", err)
	}
	return p, nil
}

// standardize turns HuJSON into JSON: comments become spaces and a comma before a closing
// bracket goes, strings left as they are.
func standardize(text string) ([]byte, error) {
	in := []byte(text)
	out := make([]byte, 0, len(in))
	for i := 0; i < len(in); i++ {
		c := in[i]
		switch {
		case c == '"':
			j := i + 1
			for ; j < len(in) && in[j] != '"'; j++ {
				if in[j] == '\\' {
					j++
				}
			}
			if j >= len(in) {
				return nil, errors.New("read the policy: a string does not end")
			}
			out = append(out, in[i:j+1]...)
			i = j
		case c == '/' && i+1 < len(in) && in[i+1] == '/':
			for i < len(in) && in[i] != '\n' {
				i++
			}
			out = append(out, '\n')
		case c == '/' && i+1 < len(in) && in[i+1] == '*':
			end := strings.Index(text[i+2:], "*/")
			if end < 0 {
				return nil, errors.New("read the policy: a /* comment does not end")
			}
			i += end + 3
			out = append(out, ' ')
		case c == ',':
			// A comma needs a value before it: "[,", "{," and ",," are no HuJSON.
			k := len(out) - 1
			for k >= 0 && (out[k] == ' ' || out[k] == '\n' || out[k] == '\t' || out[k] == '\r') {
				k--
			}
			if k < 0 || out[k] == '[' || out[k] == '{' || out[k] == ',' {
				return nil, errors.New("read the policy: a comma without a value before it")
			}
			out = append(out, c)
		case c == ']' || c == '}':
			// Drop a trailing comma (and the space after it) before the bracket.
			k := len(out) - 1
			for k >= 0 && (out[k] == ' ' || out[k] == '\n' || out[k] == '\t' || out[k] == '\r') {
				k--
			}
			if k >= 0 && out[k] == ',' {
				out = append(out[:k], out[k+1:]...)
			}
			out = append(out, c)
		default:
			out = append(out, c)
		}
	}
	return out, nil
}

// Rule is an access rule in words.
type Rule struct {
	Who   []string
	Reach []string
	// Proto names a protocol other than the default ones, if the rule sets one.
	Proto string
}

// SSH is an SSH rule in words.
type SSH struct {
	Who      []string
	To       []string
	Accounts []string
	// Check is true when each session waits for an approval; Period is how long one lasts.
	Check  bool
	Period string
}

// Group is a group with its members.
type Group struct {
	Name    string
	Members []string
}

// Reacher is who may reach a device, on which ports (and protocol, when the rule names one).
type Reacher struct {
	Who   string
	Ports string
	Proto string
}

// NodeAccess lists who may reach one device.
type NodeAccess struct {
	Node headscale.Node
	By   []Reacher
}

// Summary is a policy in words, for the policy page.
type Summary struct {
	Groups []Group
	Rules  []Rule
	SSH    []SSH
	Nodes  []NodeAccess
	// Grants counts the policy's grants, which the summary does not explain.
	Grants int
	// AllowAll: the policy has neither acls nor grants, which Headscale reads as "everything
	// may reach everything".
	AllowAll bool
	// NodesUnknown: the device list could not be read, so tags, users and addresses are not
	// expanded and no device is listed.
	NodesUnknown bool
}

// Summarize puts p in words, naming the devices of nodes that its tags, users and addresses
// stand for; nil nodes means the device list is unknown (not: there are none).
func Summarize(p Policy, nodes []headscale.Node) Summary {
	s := Summary{Grants: len(p.Grants), AllowAll: p.ACLs == nil && p.Grants == nil, NodesUnknown: nodes == nil}
	names := make([]string, 0, len(p.Groups))
	for name := range p.Groups {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		s.Groups = append(s.Groups, Group{Name: name, Members: p.Groups[name]})
	}
	for _, a := range p.ACLs {
		if a.Action != "" && a.Action != "accept" {
			continue
		}
		r := Rule{Proto: a.Proto}
		for _, src := range a.Src {
			r.Who = append(r.Who, p.describe(src, nodes, true))
		}
		for _, dst := range a.Dst {
			target, ports := splitDst(dst)
			r.Reach = append(r.Reach, p.describe(target, nodes, false)+portsText(ports))
		}
		s.Rules = append(s.Rules, r)
	}
	for _, rule := range p.SSH {
		x := SSH{Check: rule.Action == "check", Period: rule.CheckPeriod}
		for _, src := range rule.Src {
			x.Who = append(x.Who, p.describe(src, nodes, true))
		}
		for _, dst := range rule.Dst {
			x.To = append(x.To, p.describe(dst, nodes, false))
		}
		for _, u := range rule.Users {
			x.Accounts = append(x.Accounts, accountText(u))
		}
		s.SSH = append(s.SSH, x)
	}
	for _, n := range nodes {
		na := NodeAccess{Node: n}
		for _, a := range p.ACLs {
			if a.Action != "" && a.Action != "accept" {
				continue
			}
			for _, dst := range a.Dst {
				target, ports := splitDst(dst)
				if !p.matches(target, n) {
					continue
				}
				for _, src := range a.Src {
					who := p.describe(src, nodes, true)
					if target == "autogroup:self" {
						// Only the owner's own devices, and only when the rule's source
						// includes the owner.
						if !p.coversUser(src, n.User) {
							continue
						}
						who = ownerText(n) + "'s own devices"
					}
					na.By = appendReacher(na.By, Reacher{Who: who, Ports: strings.TrimPrefix(portsText(ports), " · "), Proto: a.Proto})
				}
			}
		}
		s.Nodes = append(s.Nodes, na)
	}
	return s
}

func appendReacher(list []Reacher, r Reacher) []Reacher {
	if r.Ports == "" {
		r.Ports = "all ports"
	}
	if slices.Contains(list, r) {
		return list
	}
	return append(list, r)
}

// splitDst splits an ACL destination "target:ports" ("tag:server:443,445", "*:*",
// "10.0.0.0/8:22"); a destination without ports reaches all of them.
func splitDst(dst string) (target, ports string) {
	i := strings.LastIndex(dst, ":")
	if i < 0 {
		return dst, "*"
	}
	ports = dst[i+1:]
	if ports == "*" || strings.Trim(ports, "0123456789,-") == "" {
		return dst[:i], ports
	}
	return dst, "*"
}

func portsText(ports string) string {
	switch ports {
	case "", "*":
		return ""
	}
	if strings.ContainsAny(ports, ",-") {
		return " · ports " + strings.ReplaceAll(ports, ",", ", ")
	}
	return " · port " + ports
}

// accountText names an SSH account in words.
func accountText(u string) string {
	switch u {
	case "autogroup:nonroot":
		return "any account but root"
	case "root":
		return "root"
	}
	return u
}

func ownerText(n headscale.Node) string {
	if n.User != nil && !n.IsTagged() {
		return n.User.Name
	}
	return "the owner"
}

// describe says in words whom (src) or what an alias of the policy stands for, with the
// devices or members behind it.
func (p Policy) describe(alias string, nodes []headscale.Node, src bool) string {
	list := func(names []string) string {
		if len(names) == 0 {
			return "none now"
		}
		return strings.Join(names, ", ")
	}
	switch {
	case alias == "*":
		if src {
			return "every device"
		}
		return "every device and route"
	case alias == "autogroup:member":
		return "every person's devices"
	case alias == "autogroup:tagged":
		return "every tagged device"
	case alias == "autogroup:self":
		return "their own devices"
	case alias == "autogroup:internet":
		return "the internet, through an exit node"
	case strings.HasPrefix(alias, "group:"):
		return alias + " (" + list(p.Groups[alias]) + ")"
	case strings.HasPrefix(alias, "tag:") && nodes == nil:
		return alias
	case strings.HasPrefix(alias, "tag:"):
		var names []string
		for _, n := range nodes {
			if slices.Contains(n.Tags, alias) {
				names = append(names, n.DisplayName())
			}
		}
		return alias + " (" + list(names) + ")"
	case strings.HasSuffix(alias, "@") || strings.Contains(alias, "@"):
		return strings.TrimSuffix(alias, "@") + "'s devices"
	}
	if addr, ok := p.Hosts[alias]; ok {
		return alias + " (" + addr + ")"
	}
	return alias
}

// coversUser reports whether a rule's source alias includes the person u (for
// autogroup:self, which reaches only the source's own devices).
func (p Policy) coversUser(src string, u *headscale.User) bool {
	if u == nil {
		return false
	}
	switch {
	case src == "*", src == "autogroup:member", src == "autogroup:self":
		return true
	case strings.HasPrefix(src, "group:"):
		return slices.ContainsFunc(p.Groups[src], func(m string) bool { return sameUser(m, u) })
	case strings.Contains(src, "@"):
		return sameUser(src, u)
	}
	return false
}

// matches reports whether the destination alias covers node n.
func (p Policy) matches(alias string, n headscale.Node) bool {
	var owner *headscale.User
	if n.User != nil && !n.IsTagged() {
		owner = n.User
	}
	switch {
	case alias == "*":
		return true
	case alias == "autogroup:member", alias == "autogroup:self":
		return owner != nil
	case alias == "autogroup:tagged":
		return n.IsTagged()
	case alias == "autogroup:internet":
		return false
	case strings.HasPrefix(alias, "group:"):
		return owner != nil && slices.ContainsFunc(p.Groups[alias], func(m string) bool { return sameUser(m, owner) })
	case strings.HasPrefix(alias, "tag:"):
		return slices.Contains(n.Tags, alias)
	case strings.Contains(alias, "@"):
		return owner != nil && sameUser(alias, owner)
	}
	addr := alias
	if a, ok := p.Hosts[alias]; ok {
		addr = a
	}
	prefix, err := netip.ParsePrefix(addr)
	if err != nil {
		ip, ipErr := netip.ParseAddr(addr)
		if ipErr != nil {
			return false
		}
		prefix = netip.PrefixFrom(ip, ip.BitLen())
	}
	for _, raw := range n.IPAddresses {
		if ip, err := netip.ParseAddr(raw); err == nil && prefix.Contains(ip) {
			return true
		}
	}
	return false
}

// sameUser reports whether a policy's user ("anna@", "anna@example.org") is the Headscale
// user u: by name, or by mail address (OIDC users).
func sameUser(policyUser string, u *headscale.User) bool {
	want := strings.TrimSuffix(policyUser, "@")
	return want != "" && (want == u.Name || (u.Email != "" && strings.EqualFold(policyUser, u.Email)))
}
