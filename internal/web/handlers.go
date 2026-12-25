// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"git.ciepiela.org/dawid/headpit/internal/grants"
	"git.ciepiela.org/dawid/headpit/internal/headscale"
	"git.ciepiela.org/dawid/headpit/internal/pending"
	"git.ciepiela.org/dawid/headpit/internal/policy"
)

var (
	digitsOnly = regexp.MustCompile(`^[0-9]+$`)
	tagPattern = regexp.MustCompile(`^tag:[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)
)

func (s *Server) baseView(r *http.Request, title, nav string, pend []pending.Request, gr []grants.Grant) BaseView {
	person := s.person(r)
	ids := make([]string, len(pend))
	for i, p := range pend {
		ids[i] = p.ID
	}
	return BaseView{
		Title:          title,
		Nav:            nav,
		BasePath:       s.cfg.BasePath,
		Person:         person,
		Name:           s.displayName(r, person),
		SignOutURL:     s.cfg.SignOutURL,
		Version:        s.version,
		Flash:          s.takeFlash(r, person),
		PendingCount:   len(pend),
		GrantsCount:    len(gr),
		PendingIDs:     strings.Join(ids, ","),
		GrantsEnabled:  s.grants.Enabled(),
		PendingEnabled: s.pending.Enabled(),
		LoginServer:    s.loginServer(),
	}
}

// loginServer is the address devices sign in at: Headscale's server_url when headpit reads
// its configuration, else public_url, which serves Headscale too when headpit sits under a
// path of the same host.
func (s *Server) loginServer() string {
	if s.cfg.Headscale.ConfigFile != "" {
		if sc, err := headscale.ReadServerConfig(s.cfg.Headscale.ConfigFile); err == nil && sc.ServerURL != "" {
			return strings.TrimRight(sc.ServerURL, "/")
		}
	}
	return s.cfg.PublicURL
}

func (s *Server) nodeNameMap(nodes []headscale.Node) map[string]string {
	m := make(map[string]string, len(nodes))
	for _, n := range nodes {
		m[n.ID] = n.DisplayName()
	}
	return m
}

// nodeUserMap names each person's device's owner; tagged devices have none.
func nodeUserMap(nodes []headscale.Node) map[string]string {
	m := make(map[string]string, len(nodes))
	for _, n := range nodes {
		if n.User != nil && !n.IsTagged() {
			m[n.ID] = n.User.Name
		}
	}
	return m
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != s.cfg.BasePath+"/" && r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	ctx := r.Context()
	now := s.now()
	var apiErr string
	nodes, err := s.hs.ListNodes(ctx, "")
	if err != nil {
		apiErr = err.Error()
	}
	users, uErr := s.hs.ListUsers(ctx)
	if uErr != nil && apiErr == "" {
		apiErr = uErr.Error()
	}
	sortNodes(nodes)
	gr := s.grants.List(now)
	panel, pend := s.pendingPanel("overview", "", nodes, gr, now)

	online, servers, ephemeral, pendingRoutes := 0, 0, 0, 0
	var offlineNodes []headscale.Node
	var ephemeralNodes []headscale.Node
	for _, n := range nodes {
		if n.Online {
			online++
		} else {
			offlineNodes = append(offlineNodes, n)
		}
		if n.IsServer() {
			servers++
		}
		if n.IsEphemeral() {
			ephemeral++
			ephemeralNodes = append(ephemeralNodes, n)
		}
		pendingRoutes += headscale.CountRoutes(n.PendingRoutes())
	}

	base := s.baseView(r, "Overview", "overview", pend, gr)
	keyUser := ""
	for _, u := range users {
		if u.Name == base.Person {
			keyUser = u.ID
		}
	}
	if base.Flash != nil && base.Flash.Form != nil {
		if v, ok := base.Flash.Form["user"]; ok {
			keyUser = v
		}
	}
	attention, unchecked := s.attention(r.Context(), nodes, now)
	view := OverviewView{
		Attention:      attention,
		Unchecked:      unchecked,
		ConnectOpen:    err == nil && len(nodes) == 0,
		UsersFailed:    uErr != nil,
		KeyUser:        keyUser,
		BaseView:       base,
		APIError:       apiErr,
		NodesTotal:     len(nodes),
		NodesOnline:    online,
		NodesOffline:   len(offlineNodes),
		ServersTotal:   servers,
		EphemeralTotal: ephemeral,
		UsersTotal:     len(users),
		PendingRoutes:  pendingRoutes,
		PendingPanel:   panel,
		Grants:         gr,
		GrantSettings:  s.grants.Settings(),
		Users:          users,
		EphemeralNodes: ephemeralNodes,
		OfflineNodes:   offlineNodes,
		Now:            now,
	}
	s.render(w, "overview.html", view)
}

func (s *Server) handleGrantCreate(w http.ResponseWriter, r *http.Request) {
	person := s.person(r)
	host := strings.TrimSpace(r.FormValue("host"))
	minutes, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("minutes")))
	redirect := r.FormValue("redirect")
	if redirect == "" {
		redirect = s.cfg.BasePath + "/ssh"
	}
	g, err := s.grants.Grant(host, minutes, person, s.now())
	if err != nil {
		s.redirectWithFlash(w, r, redirect, "danger", "Not granted: "+err.Error()+".")
		return
	}
	s.logger.Info("root granted", "person", person, "host", g.Host, "minutes", minutes, "until", g.Until.Format(time.RFC3339))
	s.redirectFlash(w, r, redirect, Flash{
		Kind:   "ok",
		Text:   fmt.Sprintf("Root granted on %s for %d minutes.", g.Host, minutes),
		Until:  g.Until,
		Detail: "It ends by itself; revoke it below when the work is done.",
	})
}

func (s *Server) handleGrantRevoke(w http.ResponseWriter, r *http.Request) {
	person := s.person(r)
	host := strings.TrimSpace(r.FormValue("host"))
	redirect := r.FormValue("redirect")
	if redirect == "" {
		redirect = s.cfg.BasePath + "/ssh"
	}
	if err := s.grants.Revoke(host); err != nil {
		s.redirectWithFlash(w, r, redirect, "danger", "Not revoked: "+err.Error()+".")
		return
	}
	s.logger.Info("root revoked", "person", person, "host", host)
	s.redirectWithFlash(w, r, redirect, "ok", fmt.Sprintf("Root access on %s revoked.", host))
}

func (s *Server) handleNodes(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := s.now()
	filter := r.URL.Query().Get("filter")
	query := strings.TrimSpace(r.URL.Query().Get("q"))
	var apiErr string
	nodes, err := s.hs.ListNodes(ctx, "")
	if err != nil {
		apiErr = err.Error()
	}
	users, uErr := s.hs.ListUsers(ctx)
	if uErr != nil && apiErr == "" {
		apiErr = uErr.Error()
	}
	sortNodes(nodes)

	sortBy := r.URL.Query().Get("sort")
	sortNodesBy(nodes, sortBy, now)
	// The chip filters on the server; the search only hides rows, so that the live filter of
	// the page can bring back every node of the chip.
	filtered := filterNodes(nodes, filter, "")
	shown := len(filterNodes(filtered, "", query))
	view := NodesView{
		Shown:       shown,
		NodesFailed: err != nil,
		Sort:        sortBy,
		UsersFailed: uErr != nil,
		BaseView:    s.baseView(r, "Nodes", "nodes", s.pending.List(now), s.grants.List(now)),
		APIError:    apiErr,
		Nodes:       filtered,
		Total:       len(nodes),
		Users:       users,
		Filter:      filter,
		Query:       query,
		Now:         now,
	}
	s.render(w, "nodes.html", view)
}

func (s *Server) handleNodeDetail(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !digitsOnly.MatchString(id) {
		http.NotFound(w, r)
		return
	}
	ctx := r.Context()
	now := s.now()
	node, err := s.hs.GetNode(ctx, id)
	if err != nil {
		var apiErr *headscale.APIError
		if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
			http.NotFound(w, r)
			return
		}
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/nodes", "danger", problem("Could not open the node", err))
		return
	}
	// Union of available, approved, and subnet routes so every route is controllable.
	routeSet := make(map[string]bool)
	for _, r := range node.AvailableRoutes {
		routeSet[r] = true
	}
	for _, r := range node.ApprovedRoutes {
		routeSet[r] = true
	}
	for _, r := range node.SubnetRoutes {
		routeSet[r] = true
	}
	allRoutes := make([]RouteOption, 0, len(routeSet))
	exit := false
	for route := range routeSet {
		if headscale.IsExitRoute(route) {
			exit = true
			continue
		}
		allRoutes = append(allRoutes, RouteOption{
			Value:     route,
			Prefix:    route,
			Approved:  slices.Contains(node.ApprovedRoutes, route),
			Available: slices.Contains(node.AvailableRoutes, route),
		})
	}
	sort.Slice(allRoutes, func(i, j int) bool { return allRoutes[i].Prefix < allRoutes[j].Prefix })
	if exit {
		// One option for both: an exit node with only one of them half works.
		allRoutes = append([]RouteOption{{
			Value:  exitRoutesValue,
			Prefix: headscale.ExitRouteV4 + " + " + headscale.ExitRouteV6,
			Approved: slices.Contains(node.ApprovedRoutes, headscale.ExitRouteV4) &&
				slices.Contains(node.ApprovedRoutes, headscale.ExitRouteV6),
			Available: slices.Contains(node.AvailableRoutes, headscale.ExitRouteV4) ||
				slices.Contains(node.AvailableRoutes, headscale.ExitRouteV6),
			ExitNode: true,
		}}, allRoutes...)
	}

	var baseDomain string
	if s.cfg.Headscale.ConfigFile != "" {
		if sc, err := headscale.ReadServerConfig(s.cfg.Headscale.ConfigFile); err == nil && sc.MagicDNS {
			baseDomain = sc.BaseDomain
		}
	}
	view := NodeDetailView{
		BaseDomain: baseDomain,
		BaseView:   s.baseView(r, node.DisplayName(), "nodes", s.pending.List(now), s.grants.List(now)),
		Node:       node,
		Routes:     allRoutes,
		TagsText:   strings.Join(node.Tags, ", "),
		Now:        now,
	}
	s.render(w, "node.html", view)
}

func (s *Server) handleNodeRegister(w http.ResponseWriter, r *http.Request) {
	person := s.person(r)
	user := strings.TrimSpace(r.FormValue("user"))
	key := strings.TrimSpace(r.FormValue("key"))
	if user == "" || key == "" {
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/nodes", "danger", "Select a user and enter a node key or auth ID.")
		return
	}
	var (
		node headscale.Node
		err  error
	)
	if pending.AuthIDPattern.MatchString(key) {
		node, err = s.hs.AuthRegister(r.Context(), user, key)
	} else {
		node, err = s.hs.RegisterNode(r.Context(), user, key)
	}
	if err != nil {
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/nodes", "danger", problem("Not registered", err))
		return
	}
	s.logger.Info("node registered", "person", person, "user", user, "node_id", node.ID, "name", node.DisplayName())
	s.redirectWithFlash(w, r, s.cfg.BasePath+"/nodes/"+node.ID, "ok", fmt.Sprintf("Registered node %s.", node.DisplayName()))
}

func (s *Server) handleNodeRename(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	newName := strings.TrimSpace(r.FormValue("name"))
	if !digitsOnly.MatchString(id) || newName == "" {
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/nodes", "danger", "Enter a new name.")
		return
	}
	node, err := s.hs.RenameNode(r.Context(), id, newName)
	if err != nil {
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/nodes/"+id, "danger", problem("Not renamed", err))
		return
	}
	s.logger.Info("node renamed", "person", s.person(r), "node_id", id, "new_name", node.DisplayName())
	s.redirectWithFlash(w, r, s.cfg.BasePath+"/nodes/"+id, "ok",
		fmt.Sprintf("Renamed node %s to %s: other devices reach it under the new name now.", id, node.DisplayName()))
}

func (s *Server) handleNodeTags(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !digitsOnly.MatchString(id) {
		http.NotFound(w, r)
		return
	}
	tags, err := parseTags(r.FormValue("tags"))
	if err != nil {
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/nodes/"+id, "danger", err.Error())
		return
	}
	node, err := s.hs.GetNode(r.Context(), id)
	if err != nil {
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/nodes/"+id, "danger", problem("Tags not saved", err))
		return
	}
	if sameSet(node.Tags, tags) {
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/nodes/"+id, "info", "The tags are unchanged.")
		return
	}
	if len(tags) == 0 {
		// Headscale refuses it: a tagged device belongs to its tags, not to a person.
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/nodes/"+id, "danger",
			"A tagged device keeps at least one tag; to hand it to a person, register it again.")
		return
	}
	if _, err := s.hs.SetNodeTags(r.Context(), id, tags); err != nil {
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/nodes/"+id, "danger", problem("Tags not saved", err))
		return
	}
	s.logger.Info("node tags updated", "person", s.person(r), "node_id", id, "tags", tags)
	s.redirectWithFlash(w, r, s.cfg.BasePath+"/nodes/"+id, "ok",
		fmt.Sprintf("Tags of %s: %s.", node.DisplayName(), strings.Join(tags, ", ")))
}

func (s *Server) handleNodeRoutes(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !digitsOnly.MatchString(id) {
		http.NotFound(w, r)
		return
	}
	if err := r.ParseForm(); err != nil {
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/nodes/"+id, "danger", "Invalid form submission.")
		return
	}
	cleaned := approvedRoutes(r.Form["routes"])
	before, err := s.hs.GetNode(r.Context(), id)
	if err != nil {
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/nodes/"+id, "danger", problem("Routes not saved", err))
		return
	}
	if _, err := s.hs.SetApprovedRoutes(r.Context(), id, cleaned); err != nil {
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/nodes/"+id, "danger", problem("Routes not saved", err))
		return
	}
	s.logger.Info("node routes updated", "person", s.person(r), "node_id", id, "routes", cleaned)
	s.redirectWithFlash(w, r, s.cfg.BasePath+"/nodes/"+id, "ok", routesMessage(before, cleaned))
}

func (s *Server) handleNodeExpire(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !digitsOnly.MatchString(id) {
		http.NotFound(w, r)
		return
	}
	target := s.cfg.BasePath + "/nodes/" + id
	node, err := s.hs.GetNode(r.Context(), id)
	if err != nil {
		s.redirectWithFlash(w, r, target, "danger", problem("Expiry not changed", err))
		return
	}
	name := node.DisplayName()
	mode := r.FormValue("mode")
	f := Flash{Kind: "ok"}
	if mode == "disable" {
		_, err = s.hs.ExpireNode(r.Context(), id, nil, true)
		f.Text = fmt.Sprintf("Key expiry of %s disabled: it stays signed in until you expire it.", name)
		if node.IsExpired(s.now()) {
			f.Text = fmt.Sprintf("%s is back: its expired key works again and never expires.", name)
		}
	} else {
		// A server or a device that never expires is cut off by this until someone at it signs
		// in again: its name, typed, confirms that this is meant.
		if (node.IsTagged() || !node.HasExpiry()) && strings.TrimSpace(r.FormValue("confirm")) != name {
			s.redirectWithFlash(w, r, target, "danger",
				fmt.Sprintf("Not expired: type the node's name (%s) to confirm.", name))
			return
		}
		_, err = s.hs.ExpireNode(r.Context(), id, nil, false)
		f.Text = fmt.Sprintf("Expired %s: it is disconnected until it signs in again.", name)
		f.Detail = "To undo, disable its expiry here: that brings it back without signing in."
	}
	if err != nil {
		s.redirectWithFlash(w, r, target, "danger", problem("Expiry not changed", err))
		return
	}
	s.logger.Info("node expiry updated", "person", s.person(r), "node_id", id, "mode", mode)
	s.redirectFlash(w, r, target, f)
}

func (s *Server) handleNodeDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !digitsOnly.MatchString(id) {
		http.NotFound(w, r)
		return
	}
	// The name for the message; the node is removed by its number either way.
	label := "node " + id
	if node, err := s.hs.GetNode(r.Context(), id); err == nil {
		label = node.DisplayName()
		if node.User != nil && !node.IsTagged() {
			label += " (" + node.User.Name + ")"
		}
	}
	if err := s.hs.DeleteNode(r.Context(), id); err != nil {
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/nodes/"+id, "danger", problem("Not removed", err))
		return
	}
	s.logger.Info("node deleted", "person", s.person(r), "node_id", id)
	s.redirectFlash(w, r, s.cfg.BasePath+"/nodes", Flash{
		Kind:   "ok",
		Text:   "Removed " + label + " from the mesh.",
		Detail: "To bring it back, it joins again: with a new pre-auth key or by signing in.",
		Links:  []FlashLink{{Href: s.cfg.BasePath + "/keys#create", Text: "Create a pre-auth key"}},
	})
}

func (s *Server) handleBackfillIPs(w http.ResponseWriter, r *http.Request) {
	changes, err := s.hs.BackfillNodeIPs(r.Context())
	if err != nil {
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/settings", "danger", problem("Backfill failed", err))
		return
	}
	s.logger.Info("node IPs backfilled", "person", s.person(r), "changes", len(changes))
	if len(changes) == 0 {
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/settings", "ok", "Backfill complete: all nodes already had their IPs.")
		return
	}
	s.redirectWithFlash(w, r, s.cfg.BasePath+"/settings", "ok", fmt.Sprintf("Backfill updated %d node(s).", len(changes)))
}

func (s *Server) handleUsers(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := s.now()
	var apiErr string
	users, err := s.hs.ListUsers(ctx)
	if err != nil {
		apiErr = err.Error()
	}
	nodes, nErr := s.hs.ListNodes(ctx, "")
	if nErr != nil && apiErr == "" {
		apiErr = nErr.Error()
	}
	counts := make(map[string]int)
	for _, n := range nodes {
		if n.User != nil {
			counts[n.User.ID]++
		}
	}
	sort.Slice(users, func(i, j int) bool { return users[i].Name < users[j].Name })
	rows := make([]UserRow, 0, len(users))
	for _, u := range users {
		rows = append(rows, UserRow{User: u, NodeCount: counts[u.ID]})
	}
	view := UsersView{
		UsersFailed: err != nil,
		BaseView:    s.baseView(r, "Users", "users", s.pending.List(now), s.grants.List(now)),
		APIError:    apiErr,
		Users:       rows,
		Now:         now,
	}
	s.render(w, "users.html", view)
}

func (s *Server) handleUserCreate(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.FormValue("name"))
	if name == "" {
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/users", "danger", "Enter a username.")
		return
	}
	req := headscale.CreateUserRequest{
		Name:        name,
		DisplayName: strings.TrimSpace(r.FormValue("display_name")),
		Email:       strings.TrimSpace(r.FormValue("email")),
	}
	user, err := s.hs.CreateUser(r.Context(), req)
	if err != nil {
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/users", "danger", problem("User not created", err))
		return
	}
	s.logger.Info("user created", "person", s.person(r), "user_id", user.ID, "name", user.Name)
	s.redirectWithFlash(w, r, s.cfg.BasePath+"/users", "ok", fmt.Sprintf("Created user %s.", user.Name))
}

func (s *Server) handleUserRename(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	newName := strings.TrimSpace(r.FormValue("name"))
	if !digitsOnly.MatchString(id) || newName == "" {
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/users", "danger", "Enter a new username.")
		return
	}
	user, err := s.hs.RenameUser(r.Context(), id, newName)
	if err != nil {
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/users", "danger", problem("User not renamed", err))
		return
	}
	s.logger.Info("user renamed", "person", s.person(r), "user_id", id, "name", user.Name)
	s.redirectWithFlash(w, r, s.cfg.BasePath+"/users", "ok", fmt.Sprintf("Renamed user to %s.", user.Name))
}

func (s *Server) handleUserDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !digitsOnly.MatchString(id) {
		http.NotFound(w, r)
		return
	}
	label := "user " + id
	if users, err := s.hs.ListUsers(r.Context()); err == nil {
		for _, u := range users {
			if u.ID == id {
				label = u.Name
			}
		}
	}
	if err := s.hs.DeleteUser(r.Context(), id); err != nil {
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/users", "danger", problem("Did not delete "+label, err))
		return
	}
	s.logger.Info("user deleted", "person", s.person(r), "user_id", id)
	s.redirectWithFlash(w, r, s.cfg.BasePath+"/users", "ok", "Deleted user "+label+".")
}

func (s *Server) handleKeys(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := s.now()
	var apiErr string
	users, err := s.hs.ListUsers(ctx)
	if err != nil {
		apiErr = err.Error()
	}
	preAuth, pErr := s.hs.ListPreAuthKeys(ctx)
	if pErr != nil && apiErr == "" {
		apiErr = pErr.Error()
	}
	apiKeys, aErr := s.hs.ListAPIKeys(ctx)
	if aErr != nil && apiErr == "" {
		apiErr = aErr.Error()
	}
	sort.Slice(users, func(i, j int) bool { return users[i].Name < users[j].Name })
	sort.Slice(preAuth, func(i, j int) bool { return preAuth[i].CreatedAt > preAuth[j].CreatedAt })
	sort.Slice(apiKeys, func(i, j int) bool { return apiKeys[i].CreatedAt > apiKeys[j].CreatedAt })

	// Used and expired keys pile up (each server's join makes one): out of sight unless asked.
	showAll := r.URL.Query().Get("all") == "1"
	shown := preAuth
	if !showAll {
		shown = make([]headscale.PreAuthKey, 0, len(preAuth))
		for _, k := range preAuth {
			if k.Usable(now) {
				shown = append(shown, k)
			}
		}
	}

	base := s.baseView(r, "Keys", "keys", s.pending.List(now), s.grants.List(now))
	form := keyFormFor(r.URL.Query().Get("preset"), base.Person, users)
	if u := r.URL.Query().Get("user"); digitsOnly.MatchString(u) {
		form.User = u
	}
	var own string
	for _, k := range apiKeys {
		if s.hs.UsesAPIKey(k.Prefix) {
			own = k.Prefix
		}
	}
	apiExpires := "90d"
	if base.Flash != nil && base.Flash.Form != nil {
		form = form.overlay(base.Flash.Form)
		if v, ok := base.Flash.Form["api_expires_in"]; ok {
			apiExpires = v
		}
	}
	view := KeysView{
		PreAuthFailed: pErr != nil,
		APIKeysFailed: aErr != nil,
		OwnAPIKey:     own,
		UsersFailed:   err != nil,
		Form:          form,
		APIExpiresIn:  apiExpires,
		BaseView:      base,
		APIError:      apiErr,
		Users:         users,
		PreAuthKeys:   shown,
		HiddenKeys:    len(preAuth) - len(shown),
		ShowAll:       showAll,
		APIKeys:       apiKeys,
		Now:           now,
	}
	s.render(w, "keys.html", view)
}

// keyFormFields are the pre-auth key form's fields that come back after an error.
var keyFormFields = []string{"user", "expires_in", "expires_custom", "acl_tags", "ephemeral", "reusable"}

func (s *Server) handlePreAuthCreate(w http.ResponseWriter, r *http.Request) {
	person := s.person(r)
	redirect := r.FormValue("redirect")
	if redirect == "" {
		redirect = s.cfg.BasePath + "/keys"
	}
	form := make(map[string]string, len(keyFormFields))
	for _, k := range keyFormFields {
		form[k] = strings.TrimSpace(r.FormValue(k))
	}
	fail := func(text string) {
		s.redirectFlash(w, r, redirect, Flash{Kind: "danger", Text: "No key created: " + text, Form: form})
	}
	userID := form["user"]
	if userID != "" && !digitsOnly.MatchString(userID) {
		fail("choose a user from the list.")
		return
	}
	rawExpiry := form["expires_in"]
	if rawExpiry == "custom" {
		rawExpiry = form["expires_custom"]
		if rawExpiry == "" {
			// Not the default lifetime in silence: a custom one was meant.
			fail("enter the custom lifetime (such as 3d or 2w).")
			return
		}
	}
	dur, err := parseExpiryDuration(rawExpiry, 24*time.Hour)
	if err != nil {
		fail(err.Error())
		return
	}
	tags, err := parseTags(form["acl_tags"])
	if err != nil {
		fail(err.Error())
		return
	}
	if userID == "" && len(tags) == 0 {
		fail("choose a user, or give a tag for a device without one (tag:server).")
		return
	}
	on := func(v string) bool { return v == "1" || v == "on" }
	expires := s.now().Add(dur)
	req := headscale.CreatePreAuthKeyRequest{
		User:       userID,
		Reusable:   on(form["reusable"]),
		Ephemeral:  on(form["ephemeral"]),
		Expiration: expires.UTC().Format(time.RFC3339),
		ACLTags:    tags,
	}
	created, err := s.hs.CreatePreAuthKey(r.Context(), req)
	if err != nil {
		fail(problem("Headscale", err))
		return
	}
	s.logger.Info("preauth key created", "person", person, "key_id", created.ID, "user", userID, "ephemeral", req.Ephemeral, "reusable", req.Reusable)

	owner := strings.Join(tags, ", ")
	if created.User != nil && created.User.Name != "" {
		owner = created.User.Name
	} else if userID != "" {
		owner = "user " + userID
	}
	kind := "one-time key (one device)"
	if req.Reusable {
		kind = "reusable key (any number of devices)"
	}
	detail := "Not ephemeral: a device that joins stays until you remove it."
	if req.Ephemeral {
		detail = "Ephemeral: a device that joins is removed soon after it goes offline."
	}
	login := s.loginServer()
	if login == "" {
		login = "<server URL>"
	}
	id := s.storeFlash(person, Flash{
		Kind:   "ok",
		Text:   fmt.Sprintf("Created a %s for %s, valid for %s.", kind, owner, humanDuration(dur)),
		Detail: detail,
		Until:  expires,
		Secret: created.Key,
		SecretHint: "On a computer, run the command below. On a phone or tablet, set " + login +
			" as the server in the Tailscale app (see Connect a device), then sign in with this key where the app offers it, or sign in and register the device under Nodes.",
		ShareText: "Tailscale server: " + login + "\nAuth key (" + kind + ", until " +
			expires.UTC().Format("2006-01-02 15:04 MST") + "): " + created.Key,
		// The same user stays chosen for the next key.
		Form: map[string]string{"user": userID},
	})
	s.setFlashCommand(id, "tailscale up --login-server "+login+" --auth-key "+created.Key)
	s.setFlashQR(id)
	s.redirectToFlash(w, r, redirect, id)
}

func (s *Server) handlePreAuthExpire(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.FormValue("id"))
	if !digitsOnly.MatchString(id) {
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/keys", "danger", "Invalid key ID.")
		return
	}
	if err := s.hs.ExpirePreAuthKey(r.Context(), id); err != nil {
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/keys", "danger", problem("Key not expired", err))
		return
	}
	s.logger.Info("preauth key expired", "person", s.person(r), "key_id", id)
	s.redirectWithFlash(w, r, s.cfg.BasePath+"/keys", "ok", "Expired pre-auth key.")
}

func (s *Server) handlePreAuthDelete(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.FormValue("id"))
	if !digitsOnly.MatchString(id) {
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/keys", "danger", "Invalid key ID.")
		return
	}
	if err := s.hs.DeletePreAuthKey(r.Context(), id); err != nil {
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/keys", "danger", problem("Key not deleted", err))
		return
	}
	s.logger.Info("preauth key deleted", "person", s.person(r), "key_id", id)
	s.redirectWithFlash(w, r, s.cfg.BasePath+"/keys", "ok", "Deleted pre-auth key.")
}

func (s *Server) handleAPIKeyCreate(w http.ResponseWriter, r *http.Request) {
	dur, err := parseExpiryDuration(r.FormValue("expires_in"), 90*24*time.Hour)
	if err != nil {
		s.redirectFlash(w, r, s.cfg.BasePath+"/keys", Flash{
			Kind: "danger",
			Text: "No API key created: " + err.Error(),
			Form: map[string]string{"api_expires_in": r.FormValue("expires_in")},
		})
		return
	}
	secret, err := s.hs.CreateAPIKey(r.Context(), s.now().Add(dur))
	if err != nil {
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/keys", "danger", problem("No API key created", err))
		return
	}
	s.logger.Info("api key created", "person", s.person(r), "duration", dur.String())
	s.redirectWithSecret(
		w, r, s.cfg.BasePath+"/keys", "ok",
		"Created API key.",
		secret,
		"Shown once — Headscale does not store the plaintext key and cannot show it again.",
	)
}

func (s *Server) handleAPIKeyExpire(w http.ResponseWriter, r *http.Request) {
	prefix := strings.TrimSpace(r.FormValue("prefix"))
	if prefix == "" {
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/keys", "danger", "Missing API key prefix.")
		return
	}
	if err := s.hs.ExpireAPIKey(r.Context(), prefix); err != nil {
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/keys", "danger", problem("API key not expired", err))
		return
	}
	s.logger.Info("api key expired", "person", s.person(r), "prefix", prefix)
	s.redirectWithFlash(w, r, s.cfg.BasePath+"/keys", "ok", fmt.Sprintf("Expired API key %s.", prefix))
}

func (s *Server) handleAPIKeyDelete(w http.ResponseWriter, r *http.Request) {
	prefix := strings.TrimSpace(r.FormValue("prefix"))
	if prefix == "" {
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/keys", "danger", "Missing API key prefix.")
		return
	}
	if err := s.hs.DeleteAPIKey(r.Context(), prefix); err != nil {
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/keys", "danger", problem("API key not deleted", err))
		return
	}
	s.logger.Info("api key deleted", "person", s.person(r), "prefix", prefix)
	s.redirectWithFlash(w, r, s.cfg.BasePath+"/keys", "ok", fmt.Sprintf("Deleted API key %s.", prefix))
}

func (s *Server) policyMode() string {
	if s.cfg.Headscale.ConfigFile != "" {
		if sc, err := headscale.ReadServerConfig(s.cfg.Headscale.ConfigFile); err == nil && sc.PolicyMode != "" {
			return sc.PolicyMode
		}
	}
	if s.cfg.Headscale.PolicyFile != "" {
		return "file"
	}
	return "database"
}

func (s *Server) readPolicy(ctx context.Context) (string, string, string) {
	pol, err := s.hs.GetPolicy(ctx)
	if err == nil && pol.Policy != "" {
		return pol.Policy, pol.UpdatedAt, ""
	}
	if s.cfg.Headscale.PolicyFile != "" {
		if data, fErr := os.ReadFile(s.cfg.Headscale.PolicyFile); fErr == nil {
			return string(data), "", ""
		}
	}
	if err != nil {
		return "", "", err.Error()
	}
	return "", "", ""
}

func (s *Server) handlePolicy(w http.ResponseWriter, r *http.Request) {
	now := s.now()
	mode := s.policyMode()
	content, updatedAt, apiErr := s.readPolicy(r.Context())
	var (
		summary    *policy.Summary
		summaryErr string
	)
	if strings.TrimSpace(content) != "" {
		if pol, err := policy.Parse(content); err != nil {
			summaryErr = err.Error()
		} else {
			// Without the devices the summary still explains the rules, naming none (nil:
			// unknown, which the page says).
			nodes, err := s.hs.ListNodes(r.Context(), "")
			switch {
			case err != nil:
				nodes = nil
			case nodes == nil:
				nodes = []headscale.Node{}
			}
			sortNodes(nodes)
			sum := policy.Summarize(pol, nodes)
			summary = &sum
		}
	}
	view := PolicyView{
		Summary:      summary,
		SummaryError: summaryErr,
		BaseView:     s.baseView(r, "Policy", "policy", s.pending.List(now), s.grants.List(now)),
		APIError:     apiErr,
		Mode:         mode,
		ReadOnly:     mode == "file",
		Policy:       content,
		UpdatedAt:    updatedAt,
		Now:          now,
	}
	s.render(w, "policy.html", view)
}

func (s *Server) handlePolicySave(w http.ResponseWriter, r *http.Request) {
	if s.policyMode() == "file" {
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/policy", "warn", "Policy is managed in file mode and is read-only here.")
		return
	}
	if err := r.ParseForm(); err != nil {
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/policy", "danger", "The policy was not saved: the form could not be read (larger than 1 MiB?).")
		return
	}
	text := r.PostForm.Get("policy")
	if strings.TrimSpace(text) == "" {
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/policy", "danger", "The policy was not saved: it is empty.")
		return
	}
	if _, err := s.hs.SetPolicy(r.Context(), text); err != nil {
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/policy", "danger", problem("Policy not saved", err))
		return
	}
	s.logger.Info("policy updated", "person", s.person(r), "bytes", len(text))
	s.redirectWithFlash(w, r, s.cfg.BasePath+"/policy", "ok", "Saved and applied policy.")
}

func (s *Server) handlePolicyCheck(w http.ResponseWriter, r *http.Request) {
	text := r.FormValue("policy")
	if strings.TrimSpace(text) == "" {
		text, _, _ = s.readPolicy(r.Context())
	}
	if err := s.hs.CheckPolicy(r.Context(), text); err != nil {
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/policy", "danger", "Policy check failed: "+err.Error())
		return
	}
	s.redirectWithFlash(w, r, s.cfg.BasePath+"/policy", "ok", "Policy is valid.")
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := s.now()
	start := time.Now()
	health, err := s.hs.Health(ctx)
	latency := time.Since(start)
	var apiErr string
	if err != nil {
		apiErr = err.Error()
	}
	var (
		hsCfg    *headscale.ServerConfig
		hsCfgErr string
	)
	if s.cfg.Headscale.ConfigFile != "" {
		sc, cErr := headscale.ReadServerConfig(s.cfg.Headscale.ConfigFile)
		if cErr != nil {
			hsCfgErr = cErr.Error()
		} else {
			hsCfg = &sc
		}
	}
	view := SettingsView{
		BaseView:     s.baseView(r, "Settings", "settings", s.pending.List(now), s.grants.List(now)),
		APIError:     apiErr,
		Healthy:      err == nil && health.DatabaseConnectivity,
		LatencyMS:    latency.Milliseconds(),
		HeadscaleURL: s.cfg.Headscale.URL,
		ServerConfig: hsCfg,
		ConfigError:  hsCfgErr,
		Now:          now,
	}
	s.render(w, "settings.html", view)
}

func sortNodes(nodes []headscale.Node) {
	sort.Slice(nodes, func(i, j int) bool {
		if nodes[i].Online != nodes[j].Online {
			return nodes[i].Online
		}
		return strings.ToLower(nodes[i].DisplayName()) < strings.ToLower(nodes[j].DisplayName())
	})
}

func filterNodes(nodes []headscale.Node, filter, query string) []headscale.Node {
	q := strings.ToLower(query)
	var out []headscale.Node
	for _, n := range nodes {
		switch filter {
		case "online":
			if !n.Online {
				continue
			}
		case "offline":
			if n.Online {
				continue
			}
		case "servers":
			if !n.IsServer() {
				continue
			}
		case "ephemeral":
			if !n.IsEphemeral() {
				continue
			}
		case "routes":
			if len(n.PendingRoutes()) == 0 {
				continue
			}
		case "exit":
			if !n.IsExitNode() && !n.OffersExitNode() {
				continue
			}
		}
		if q != "" && !nodeMatches(n, q) {
			continue
		}
		out = append(out, n)
	}
	return out
}

func nodeMatches(n headscale.Node, q string) bool {
	if strings.Contains(strings.ToLower(n.DisplayName()), q) || strings.Contains(strings.ToLower(n.Name), q) {
		return true
	}
	if n.User != nil && strings.Contains(strings.ToLower(n.User.Name), q) {
		return true
	}
	for _, ip := range n.IPAddresses {
		if strings.Contains(strings.ToLower(ip), q) {
			return true
		}
	}
	for _, tag := range n.Tags {
		if strings.Contains(strings.ToLower(tag), q) {
			return true
		}
	}
	return false
}

// exitRoutesValue is the form value of the exit node option: both exit routes.
const exitRoutesValue = "exit"

// approvedRoutes turns the submitted routes into Headscale's list: the exit node option, or
// either exit route alone, approves both.
func approvedRoutes(submitted []string) []string {
	out := make([]string, 0, len(submitted)+1)
	exit := false
	for _, rt := range submitted {
		rt = strings.TrimSpace(rt)
		switch {
		case rt == "":
		case rt == exitRoutesValue || headscale.IsExitRoute(rt):
			exit = true
		case !slices.Contains(out, rt):
			out = append(out, rt)
		}
	}
	if exit {
		out = append(out, headscale.ExitRouteV4, headscale.ExitRouteV6)
	}
	return out
}

// sameSet reports whether a and b hold the same strings, in any order.
func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for _, x := range a {
		if !slices.Contains(b, x) {
			return false
		}
	}
	return true
}

func parseTags(raw string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return []string{}, nil
	}
	parts := strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' })
	seen := make(map[string]bool)
	var out []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if !strings.HasPrefix(p, "tag:") {
			p = "tag:" + p
		}
		if !tagPattern.MatchString(p) {
			return nil, fmt.Errorf("invalid tag %q (use tag:name with letters, digits, ., _, -)", p)
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out, nil
}

// maxKeyLifetime is the longest lifetime a key may get.
const maxKeyLifetime = 10 * 365 * 24 * time.Hour

// durationWords matches a duration in words: "30m", "12 hours", "7d", "2 weeks".
var durationWords = regexp.MustCompile(`^(\d+)\s*(m|mins?|minutes?|h|hrs?|hours?|d|days?|w|weeks?)$`)

// parseExpiryDuration reads a key's lifetime: a number with a unit (m, h, d, w, also spelled
// out: "3 days") or a Go duration (1h30m), from a minute to ten years; empty gives fallback.
func parseExpiryDuration(raw string, fallback time.Duration) (time.Duration, error) {
	raw = strings.ToLower(strings.TrimSpace(raw))
	if raw == "" {
		return fallback, nil
	}
	bad := fmt.Errorf("%q is no lifetime headpit understands: enter one such as 1h, 24h, 7d or 2w (from 1 minute to 10 years)", raw)
	var d time.Duration
	if m := durationWords.FindStringSubmatch(raw); m != nil {
		unit := map[byte]time.Duration{'m': time.Minute, 'h': time.Hour, 'd': 24 * time.Hour, 'w': 7 * 24 * time.Hour}[m[2][0]]
		// Checked before multiplying: a huge count would overflow into a short duration.
		n, err := strconv.Atoi(m[1])
		if err != nil || n > int(maxKeyLifetime/unit) {
			return 0, bad
		}
		d = time.Duration(n) * unit
	} else {
		var err error
		if d, err = time.ParseDuration(raw); err != nil {
			return 0, bad
		}
	}
	if d < time.Minute || d > maxKeyLifetime {
		return 0, bad
	}
	return d, nil
}

// problem turns a failed Headscale call into a sentence: what did not happen, and why as far
// as Headscale said.
func problem(what string, err error) string {
	var apiErr *headscale.APIError
	switch {
	case errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound:
		return what + ": Headscale does not know it (removed meanwhile?)."
	case errors.As(err, &apiErr) && apiErr.Message != "":
		return what + ": Headscale refused: " + apiErr.Message
	case errors.As(err, &apiErr):
		return fmt.Sprintf("%s: Headscale refused (%d).", what, apiErr.StatusCode)
	}
	return what + ": could not reach Headscale (" + err.Error() + "). Check that it runs, then try again."
}

// routesMessage says what saving the routes changed: the subnets approved and withdrawn and
// whether the device is an exit node.
func routesMessage(before headscale.Node, after []string) string {
	wasExit := slices.Contains(before.ApprovedRoutes, headscale.ExitRouteV4)
	isExit := slices.Contains(after, headscale.ExitRouteV4)
	var added, removed []string
	for _, rt := range after {
		if !headscale.IsExitRoute(rt) && !slices.Contains(before.ApprovedRoutes, rt) {
			added = append(added, rt)
		}
	}
	for _, rt := range before.ApprovedRoutes {
		if !headscale.IsExitRoute(rt) && !slices.Contains(after, rt) {
			removed = append(removed, rt)
		}
	}
	var parts []string
	if len(added) > 0 {
		parts = append(parts, "approved "+strings.Join(added, ", "))
	}
	if len(removed) > 0 {
		parts = append(parts, "withdrawn "+strings.Join(removed, ", "))
	}
	switch {
	case isExit && !wasExit:
		parts = append(parts, "exit node: enabled")
	case !isExit && wasExit:
		parts = append(parts, "exit node: disabled")
	}
	if len(parts) == 0 {
		return fmt.Sprintf("Routes on %s unchanged (%d approved).", before.DisplayName(), headscale.CountRoutes(after))
	}
	return fmt.Sprintf("Routes on %s: %s.", before.DisplayName(), strings.Join(parts, "; "))
}

// keyFormFor returns the pre-auth key form for a preset: "server" (tag-only, reusable, 7 days),
// "temporary" (ephemeral, 1 hour), else a family device's (one-time, a day, for the person).
func keyFormFor(preset, person string, users []headscale.User) KeyForm {
	var me string
	for _, u := range users {
		if u.Name == person {
			me = u.ID
		}
	}
	switch preset {
	case "server":
		return KeyForm{Preset: preset, ExpiresIn: "7d", Tags: "tag:server", Reusable: true}
	case "temporary":
		return KeyForm{Preset: preset, User: me, ExpiresIn: "1h", Ephemeral: true}
	}
	return KeyForm{Preset: "family", User: me, ExpiresIn: "24h"}
}

// overlay fills the form with submitted values (from a flash): all of them after an error,
// only the user after a key was made.
func (f KeyForm) overlay(v map[string]string) KeyForm {
	if user, ok := v["user"]; ok {
		f.User = user
	}
	if _, ok := v["expires_in"]; !ok {
		return f
	}
	f.Preset = ""
	f.ExpiresIn, f.Custom, f.Tags = v["expires_in"], v["expires_custom"], v["acl_tags"]
	if !slices.ContainsFunc(keyExpiryChoices, func(c struct{ Value, Label string }) bool { return c.Value == f.ExpiresIn }) {
		// A lifetime the list does not offer (an old form's, the overview's) is a custom one.
		if f.ExpiresIn != "custom" {
			f.Custom = f.ExpiresIn
		}
		f.ExpiresIn = "custom"
	}
	f.Ephemeral = v["ephemeral"] == "1" || v["ephemeral"] == "on"
	f.Reusable = v["reusable"] == "1" || v["reusable"] == "on"
	return f
}

// sortNodesBy orders nodes for the list: by "seen", the longest offline first (online ones
// last); by "expiry", the soonest key expiry first (never-expiring last); else online first,
// by name.
func sortNodesBy(nodes []headscale.Node, by string, now time.Time) {
	sortNodes(nodes)
	switch by {
	case "seen":
		seen := func(n headscale.Node) time.Time {
			if n.Online {
				return now
			}
			t, err := time.Parse(time.RFC3339Nano, n.LastSeen)
			if err != nil {
				return time.Time{}
			}
			return t
		}
		sort.SliceStable(nodes, func(i, j int) bool { return seen(nodes[i]).Before(seen(nodes[j])) })
	case "expiry":
		expiry := func(n headscale.Node) time.Time {
			if t, ok := n.ExpiryTime(); ok {
				return t
			}
			return time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)
		}
		sort.SliceStable(nodes, func(i, j int) bool { return expiry(nodes[i]).Before(expiry(nodes[j])) })
	}
}

// attention collects the overview's "Needs attention": nodes whose key expired (they are out
// until they sign in again) or expires within a week, reusable pre-auth keys that expire
// within a week, and API keys that expired or expire within 30 days, headpit's own first.
//
// unchecked names what could not be checked (a list that failed to load), so that an empty
// or short list is not taken for "all is well".
func (s *Server) attention(ctx context.Context, nodes []headscale.Node, now time.Time) (out []AttentionItem, unchecked []string) {
	base := s.cfg.BasePath
	label := func(n headscale.Node) string {
		if n.User != nil && !n.IsTagged() {
			return n.DisplayName() + " (" + n.User.Name + ")"
		}
		return n.DisplayName()
	}
	for _, n := range nodes {
		t, ok := n.ExpiryTime()
		switch {
		case !ok || n.IsEphemeral():
		case !t.After(now):
			item := AttentionItem{
				Kind: "danger", Label: label(n), Href: base + "/nodes/" + n.ID,
				Text: "is out of the mesh: its key expired", At: t, AtMode: timeAgo,
				Action: "Send a new key", ActionHref: base + "/keys?preset=family#create",
			}
			if n.IsTagged() {
				item.ActionHref = base + "/keys?preset=server#create"
			} else if n.User != nil {
				item.ActionHref = base + "/keys?preset=family&user=" + url.QueryEscape(n.User.ID) + "#create"
			}
			out = append(out, item)
		case !t.After(now.Add(7 * 24 * time.Hour)):
			out = append(out, AttentionItem{
				Kind: "warn", Label: label(n), Href: base + "/nodes/" + n.ID,
				Text: "must sign in again: its key expires", At: t, AtMode: timeIn,
			})
		}
	}
	if keys, err := s.hs.ListPreAuthKeys(ctx); err != nil {
		unchecked = append(unchecked, "pre-auth keys")
	} else {
		for _, k := range keys {
			t, err := time.Parse(time.RFC3339Nano, k.Expiration)
			if err != nil || !k.Reusable || !k.Usable(now) || t.After(now.Add(7*24*time.Hour)) {
				continue
			}
			owner := strings.Join(k.ACLTags, ", ")
			if k.User != nil {
				owner = k.User.Name
			}
			out = append(out, AttentionItem{
				Kind: "warn", Label: "Reusable key " + k.MaskedKey() + " (" + owner + ")", Href: base + "/keys",
				Text: "expires", At: t, AtMode: timeIn,
			})
		}
	}
	if keys, err := s.hs.ListAPIKeys(ctx); err != nil {
		unchecked = append(unchecked, "API keys")
	} else {
		for _, k := range keys {
			t, err := time.Parse(time.RFC3339Nano, k.Expiration)
			if err != nil || t.After(now.Add(30*24*time.Hour)) {
				continue
			}
			own := s.hs.UsesAPIKey(k.Prefix)
			if t.Before(now.Add(-7*24*time.Hour)) && !own {
				// Long expired and not headpit's: the keys page shows it, it needs nothing.
				continue
			}
			item := AttentionItem{Kind: "warn", Label: "API key " + k.Prefix, Href: base + "/keys#api", Text: "expires", At: t, AtMode: timeIn}
			if !t.After(now) {
				item.Kind, item.Text, item.AtMode = "danger", "expired", timeAgo
			}
			if own {
				item.Kind = "danger"
				item.Label = "headpit's own API key " + k.Prefix
				item.Action = "Create a new one and put it in headscale.api_key_file"
				item.ActionHref = base + "/keys#api"
				out = append([]AttentionItem{item}, out...)
				continue
			}
			out = append(out, item)
		}
	}
	return out, unchecked
}
