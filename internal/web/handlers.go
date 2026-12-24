// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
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

func (s *Server) enrichPending(reqs []pending.Request, nodes []headscale.Node) []PendingRow {
	names := s.nodeNameMap(nodes)
	users := nodeUserMap(nodes)
	rows := make([]PendingRow, 0, len(reqs))
	for _, req := range reqs {
		src := names[req.SrcNode]
		if src == "" {
			src = "node " + req.SrcNode
		}
		dst := names[req.DstNode]
		if dst == "" {
			dst = "node " + req.DstNode
		}
		rows = append(rows, PendingRow{
			Request:  req,
			SrcLabel: src,
			SrcUser:  users[req.SrcNode],
			DstLabel: dst,
		})
	}
	return rows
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
	pend := s.pending.List(now)
	gr := s.grants.List(now)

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

	view := OverviewView{
		BaseView:       s.baseView(r, "Overview", "overview", pend, gr),
		APIError:       apiErr,
		NodesTotal:     len(nodes),
		NodesOnline:    online,
		NodesOffline:   len(offlineNodes),
		ServersTotal:   servers,
		EphemeralTotal: ephemeral,
		UsersTotal:     len(users),
		PendingRoutes:  pendingRoutes,
		Pending:        s.enrichPending(pend, nodes),
		Grants:         gr,
		GrantSettings:  s.grants.Settings(),
		Users:          users,
		EphemeralNodes: ephemeralNodes,
		OfflineNodes:   offlineNodes,
		Now:            now,
	}
	s.render(w, "overview.html", view)
}

func (s *Server) handleSSH(w http.ResponseWriter, r *http.Request) {
	s.renderSSHPage(w, r, "")
}

func (s *Server) handleApproveView(w http.ResponseWriter, r *http.Request) {
	only := strings.TrimSpace(r.PathValue("id"))
	if only == "" {
		only = strings.TrimSpace(r.URL.Query().Get("id"))
	}
	s.renderSSHPage(w, r, only)
}

func (s *Server) renderSSHPage(w http.ResponseWriter, r *http.Request, focusID string) {
	ctx := r.Context()
	now := s.now()
	nodes, err := s.hs.ListNodes(ctx, "")
	var apiErr string
	if err != nil {
		apiErr = err.Error()
	}
	allPend := s.pending.List(now)
	gr := s.grants.List(now)

	filtered := allPend
	focusMatched := false
	if focusID != "" {
		filtered = nil
		for _, p := range allPend {
			if p.ID == focusID {
				filtered = append(filtered, p)
				focusMatched = true
			}
		}
	}

	view := SSHView{
		BaseView:      s.baseView(r, "SSH & Root", "ssh", allPend, gr),
		APIError:      apiErr,
		Pending:       s.enrichPending(filtered, nodes),
		FocusID:       focusID,
		FocusValid:    focusID != "" && pending.AuthIDPattern.MatchString(focusID),
		FocusMatched:  focusMatched,
		Grants:        gr,
		GrantSettings: s.grants.Settings(),
		Recent:        s.pending.Recent(),
		Now:           now,
	}
	s.render(w, "ssh.html", view)
}

func (s *Server) handleSSHApprove(w http.ResponseWriter, r *http.Request) {
	s.handleSSHDecision(w, r, true)
}

func (s *Server) handleSSHReject(w http.ResponseWriter, r *http.Request) {
	s.handleSSHDecision(w, r, false)
}

func (s *Server) handleSSHDecision(w http.ResponseWriter, r *http.Request, approve bool) {
	person := s.person(r)
	authID := strings.TrimSpace(r.FormValue("id"))
	redirect := r.FormValue("redirect")
	if redirect == "" {
		redirect = s.cfg.BasePath + "/ssh"
	}
	if !pending.AuthIDPattern.MatchString(authID) {
		s.redirectWithFlash(w, r, redirect, "danger", "That is not a valid auth ID (expected hskey-authreq-…).")
		return
	}

	// Capture source/destination labels from current pending list for the decision log.
	now := s.now()
	var srcLabel, dstLabel, sshUser string
	if nodes, err := s.hs.ListNodes(r.Context(), ""); err == nil {
		names := s.nodeNameMap(nodes)
		for _, req := range s.pending.List(now) {
			if req.ID == authID {
				srcLabel = names[req.SrcNode]
				dstLabel = names[req.DstNode]
				sshUser = req.User
				break
			}
		}
	}

	var err error
	if approve {
		err = s.hs.AuthApprove(r.Context(), authID)
	} else {
		err = s.hs.AuthReject(r.Context(), authID)
	}
	if err != nil {
		var apiErr *headscale.APIError
		if errors.As(err, &apiErr) {
			s.redirectWithFlash(
				w, r, redirect, "warn",
				fmt.Sprintf("Headscale refused it (%d): it may already be decided or the client stopped waiting.", apiErr.StatusCode),
			)
			return
		}
		s.redirectWithFlash(w, r, redirect, "danger", "Could not contact Headscale: "+err.Error())
		return
	}
	action := "refused"
	msg := "Refused: nothing runs on the server."
	if approve {
		action = "approved"
		msg = "Approved: the SSH session is allowed to run."
	}
	if err := s.pending.Record(pending.Decision{
		ID:       authID,
		Action:   action,
		By:       person,
		At:       now,
		SrcLabel: srcLabel,
		DstLabel: dstLabel,
		User:     sshUser,
	}); err != nil {
		s.logger.Warn("keep ssh decision", "err", err)
	}
	s.logger.Info("ssh decision", "person", person, "action", action, "auth_id", authID, "dst", dstLabel, "user", sshUser)
	s.redirectWithFlash(w, r, redirect, "ok", msg)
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
		s.redirectWithFlash(w, r, redirect, "danger", err.Error())
		return
	}
	s.logger.Info("root granted", "person", person, "host", g.Host, "minutes", minutes, "until", g.Until.Format(time.RFC3339))
	s.redirectWithFlash(
		w, r, redirect, "ok",
		fmt.Sprintf("Root granted on %s for %d minutes (until %s); each session still waits for approval.",
			g.Host, minutes, g.Until.Local().Format("15:04")),
	)
}

func (s *Server) handleGrantRevoke(w http.ResponseWriter, r *http.Request) {
	person := s.person(r)
	host := strings.TrimSpace(r.FormValue("host"))
	redirect := r.FormValue("redirect")
	if redirect == "" {
		redirect = s.cfg.BasePath + "/ssh"
	}
	if err := s.grants.Revoke(host); err != nil {
		s.redirectWithFlash(w, r, redirect, "danger", err.Error())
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

	filtered := filterNodes(nodes, filter, query)
	view := NodesView{
		BaseView: s.baseView(r, "Nodes", "nodes", s.pending.List(now), s.grants.List(now)),
		APIError: apiErr,
		Nodes:    filtered,
		Total:    len(nodes),
		Users:    users,
		Filter:   filter,
		Query:    query,
		Now:      now,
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
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/nodes", "danger", err.Error())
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

	view := NodeDetailView{
		BaseView: s.baseView(r, node.DisplayName(), "nodes", s.pending.List(now), s.grants.List(now)),
		Node:     node,
		Routes:   allRoutes,
		TagsText: strings.Join(node.Tags, ", "),
		Now:      now,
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
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/nodes", "danger", err.Error())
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
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/nodes/"+id, "danger", err.Error())
		return
	}
	s.logger.Info("node renamed", "person", s.person(r), "node_id", id, "new_name", node.DisplayName())
	s.redirectWithFlash(w, r, s.cfg.BasePath+"/nodes/"+id, "ok", fmt.Sprintf("Renamed node to %s.", node.DisplayName()))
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
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/nodes/"+id, "danger", err.Error())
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
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/nodes/"+id, "danger", err.Error())
		return
	}
	s.logger.Info("node tags updated", "person", s.person(r), "node_id", id, "tags", tags)
	s.redirectWithFlash(w, r, s.cfg.BasePath+"/nodes/"+id, "ok", "Updated node tags.")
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
	if _, err := s.hs.SetApprovedRoutes(r.Context(), id, cleaned); err != nil {
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/nodes/"+id, "danger", err.Error())
		return
	}
	s.logger.Info("node routes updated", "person", s.person(r), "node_id", id, "routes", cleaned)
	s.redirectWithFlash(w, r, s.cfg.BasePath+"/nodes/"+id, "ok",
		fmt.Sprintf("Approved %d route(s).", headscale.CountRoutes(cleaned)))
}

func (s *Server) handleNodeExpire(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !digitsOnly.MatchString(id) {
		http.NotFound(w, r)
		return
	}
	mode := r.FormValue("mode")
	var (
		err error
		msg string
	)
	if mode == "disable" {
		_, err = s.hs.ExpireNode(r.Context(), id, nil, true)
		msg = "Disabled node key expiry."
	} else {
		_, err = s.hs.ExpireNode(r.Context(), id, nil, false)
		msg = "Expired node immediately."
	}
	if err != nil {
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/nodes/"+id, "danger", err.Error())
		return
	}
	s.logger.Info("node expiry updated", "person", s.person(r), "node_id", id, "mode", mode)
	s.redirectWithFlash(w, r, s.cfg.BasePath+"/nodes/"+id, "ok", msg)
}

func (s *Server) handleNodeDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !digitsOnly.MatchString(id) {
		http.NotFound(w, r)
		return
	}
	if err := s.hs.DeleteNode(r.Context(), id); err != nil {
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/nodes/"+id, "danger", err.Error())
		return
	}
	s.logger.Info("node deleted", "person", s.person(r), "node_id", id)
	s.redirectWithFlash(w, r, s.cfg.BasePath+"/nodes", "ok", fmt.Sprintf("Removed node %s from the mesh.", id))
}

func (s *Server) handleBackfillIPs(w http.ResponseWriter, r *http.Request) {
	changes, err := s.hs.BackfillNodeIPs(r.Context())
	if err != nil {
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/settings", "danger", err.Error())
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
		BaseView: s.baseView(r, "Users", "users", s.pending.List(now), s.grants.List(now)),
		APIError: apiErr,
		Users:    rows,
		Now:      now,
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
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/users", "danger", err.Error())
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
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/users", "danger", err.Error())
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
	if err := s.hs.DeleteUser(r.Context(), id); err != nil {
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/users", "danger", err.Error())
		return
	}
	s.logger.Info("user deleted", "person", s.person(r), "user_id", id)
	s.redirectWithFlash(w, r, s.cfg.BasePath+"/users", "ok", fmt.Sprintf("Deleted user %s.", id))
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

	view := KeysView{
		BaseView:    s.baseView(r, "Keys", "keys", s.pending.List(now), s.grants.List(now)),
		APIError:    apiErr,
		Users:       users,
		PreAuthKeys: shown,
		HiddenKeys:  len(preAuth) - len(shown),
		ShowAll:     showAll,
		APIKeys:     apiKeys,
		Now:         now,
	}
	s.render(w, "keys.html", view)
}

func (s *Server) handlePreAuthCreate(w http.ResponseWriter, r *http.Request) {
	person := s.person(r)
	redirect := r.FormValue("redirect")
	if redirect == "" {
		redirect = s.cfg.BasePath + "/keys"
	}
	userID := strings.TrimSpace(r.FormValue("user"))
	if userID != "" && !digitsOnly.MatchString(userID) {
		s.redirectWithFlash(w, r, redirect, "danger", "Select a valid user.")
		return
	}
	dur, err := parseExpiryDuration(r.FormValue("expires_in"), time.Hour)
	if err != nil {
		s.redirectWithFlash(w, r, redirect, "danger", err.Error())
		return
	}
	tags, err := parseTags(r.FormValue("acl_tags"))
	if err != nil {
		s.redirectWithFlash(w, r, redirect, "danger", err.Error())
		return
	}
	if userID == "" && len(tags) == 0 {
		s.redirectWithFlash(w, r, redirect, "danger", "Choose a user or provide at least one ACL tag.")
		return
	}
	req := headscale.CreatePreAuthKeyRequest{
		User:       userID,
		Reusable:   r.FormValue("reusable") == "1" || r.FormValue("reusable") == "on",
		Ephemeral:  r.FormValue("ephemeral") == "1" || r.FormValue("ephemeral") == "on",
		Expiration: s.now().Add(dur).UTC().Format(time.RFC3339),
		ACLTags:    tags,
	}
	created, err := s.hs.CreatePreAuthKey(r.Context(), req)
	if err != nil {
		s.redirectWithFlash(w, r, redirect, "danger", err.Error())
		return
	}
	s.logger.Info("preauth key created", "person", person, "key_id", created.ID, "user", userID, "ephemeral", req.Ephemeral, "reusable", req.Reusable)
	hint := "Shown once. On the device, run this command to join; the key works until it expires"
	if req.Reusable {
		hint += ", for any number of devices."
	} else {
		hint += ", for one device."
	}
	login := s.loginServer()
	if login == "" {
		login = "<server URL>"
	}
	id := s.setFlash(person, "ok", "Created pre-auth key.", created.Key, hint)
	s.setFlashCommand(id, "tailscale up --login-server "+login+" --auth-key "+created.Key)
	s.redirectToFlash(w, r, redirect, id)
}

func (s *Server) handlePreAuthExpire(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.FormValue("id"))
	if !digitsOnly.MatchString(id) {
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/keys", "danger", "Invalid key ID.")
		return
	}
	if err := s.hs.ExpirePreAuthKey(r.Context(), id); err != nil {
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/keys", "danger", err.Error())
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
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/keys", "danger", err.Error())
		return
	}
	s.logger.Info("preauth key deleted", "person", s.person(r), "key_id", id)
	s.redirectWithFlash(w, r, s.cfg.BasePath+"/keys", "ok", "Deleted pre-auth key.")
}

func (s *Server) handleAPIKeyCreate(w http.ResponseWriter, r *http.Request) {
	dur, err := parseExpiryDuration(r.FormValue("expires_in"), 90*24*time.Hour)
	if err != nil {
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/keys", "danger", err.Error())
		return
	}
	secret, err := s.hs.CreateAPIKey(r.Context(), s.now().Add(dur))
	if err != nil {
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/keys", "danger", err.Error())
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
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/keys", "danger", err.Error())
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
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/keys", "danger", err.Error())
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
	view := PolicyView{
		BaseView:  s.baseView(r, "Policy", "policy", s.pending.List(now), s.grants.List(now)),
		APIError:  apiErr,
		Mode:      mode,
		ReadOnly:  mode == "file",
		Policy:    content,
		UpdatedAt: updatedAt,
		Now:       now,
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
		s.redirectWithFlash(w, r, s.cfg.BasePath+"/policy", "danger", err.Error())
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

func (s *Server) handleLiveJSON(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := s.now()
	pend := s.pending.List(now)
	gr := s.grants.List(now)
	nodes, _ := s.hs.ListNodes(ctx, "")
	online := 0
	for _, n := range nodes {
		if n.Online {
			online++
		}
	}
	ids := make([]string, len(pend))
	for i, p := range pend {
		ids[i] = p.ID
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"pending_count": len(pend),
		"pending_ids":   strings.Join(ids, ","),
		"grants_count":  len(gr),
		"nodes_total":   len(nodes),
		"nodes_online":  online,
	})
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

func parseExpiryDuration(raw string, fallback time.Duration) (time.Duration, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fallback, nil
	}
	if strings.HasSuffix(raw, "d") {
		days, err := strconv.Atoi(strings.TrimSuffix(raw, "d"))
		if err != nil || days < 1 || days > 3650 {
			return 0, fmt.Errorf("invalid duration %q", raw)
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d < time.Minute || d > 10*365*24*time.Hour {
		return 0, fmt.Errorf("invalid duration %q (examples: 1h, 24h, 30d, 365d)", raw)
	}
	return d, nil
}
