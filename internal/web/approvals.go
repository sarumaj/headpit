// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"net/http"
	"strconv"
	"strings"
	"time"

	"git.ciepiela.org/dawid/headpit/internal/grants"
	"git.ciepiela.org/dawid/headpit/internal/headscale"
	"git.ciepiela.org/dawid/headpit/internal/pending"
)

// rootUser is the account whose SSH requests get a warning.
const rootUser = "root"

// enrichPending names each request's devices and owner, the root grant on its server, and
// when it leaves the queue.
func (s *Server) enrichPending(reqs []pending.Request, nodes []headscale.Node, gr []grants.Grant) []PendingRow {
	names := s.nodeNameMap(nodes)
	users := nodeUserMap(nodes)
	hosts := make(map[string]string, len(nodes))
	for _, n := range nodes {
		hosts[n.ID] = n.Name
	}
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
		row := PendingRow{
			Request:  req,
			SrcLabel: src,
			SrcUser:  users[req.SrcNode],
			DstLabel: dst,
			Root:     req.User == rootUser,
			Expires:  req.Time.Add(s.pending.Window()),
		}
		// A grant file is named after the server (grants.hosts): its MagicDNS or host name.
		for i := range gr {
			if gr[i].Host == dst || gr[i].Host == hosts[req.DstNode] {
				row.Grant = &gr[i]
				break
			}
		}
		rows = append(rows, row)
	}
	return rows
}

// pendingPanel reads the queue for the panel of view ("overview" or "ssh"), only focusID's
// request when one is named, and returns it with every waiting request (for the badge).
func (s *Server) pendingPanel(
	view, focusID string, nodes []headscale.Node, gr []grants.Grant, now time.Time,
) (PendingPanel, []pending.Request) {
	all, err := s.pending.ListErr(now)
	panel := PendingPanel{
		BasePath:      s.cfg.BasePath,
		View:          view,
		Enabled:       s.pending.Enabled(),
		GrantsEnabled: s.grants.Enabled(),
		FocusID:       focusID,
		FocusValid:    focusID != "" && pending.AuthIDPattern.MatchString(focusID),
		Redirect:      s.cfg.BasePath + "/",
		Now:           now,
	}
	if view == "ssh" {
		panel.Redirect = s.cfg.BasePath + "/ssh"
	}
	if err != nil {
		s.logger.Warn("read pending ssh log", "err", err)
		panel.Err = err.Error()
	}
	shown := all
	if focusID != "" {
		shown = nil
		for _, p := range all {
			if p.ID == focusID {
				shown = append(shown, p)
				panel.FocusMatched = true
			}
		}
	}
	panel.Rows = s.enrichPending(shown, nodes, gr)
	ids := make([]string, len(all))
	for i, p := range all {
		ids[i] = p.ID
	}
	panel.IDs = strings.Join(ids, ",")
	panel.Rev = pendingRev(s.enrichPending(all, nodes, gr))
	return panel, all
}

// pendingRev digests what the request cards show besides the IDs, so that the live poll also
// swaps the panel when a root grant starts or ends or a device is renamed while a request
// waits. Relative times are left out: the page keeps those current itself.
func pendingRev(rows []PendingRow) string {
	h := fnv.New64a()
	for _, r := range rows {
		fmt.Fprintf(h, "%s\x00%s\x00%s\x00%s\x00", r.ID, r.SrcLabel, r.SrcUser, r.DstLabel)
		if r.Grant != nil {
			fmt.Fprintf(h, "%s\x00%d\x00%s", r.Grant.Host, r.Grant.Until.Unix(), r.Grant.By)
		}
		h.Write([]byte{1})
	}
	return strconv.FormatUint(h.Sum64(), 36)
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
	gr := s.grants.List(now)
	panel, all := s.pendingPanel("ssh", focusID, nodes, gr, now)
	view := SSHView{
		BaseView:      s.baseView(r, "SSH approvals", "ssh", all, gr),
		APIError:      apiErr,
		PendingPanel:  panel,
		FocusID:       focusID,
		Grants:        gr,
		GrantSettings: s.grants.Settings(),
		Recent:        s.pending.Recent(),
		Now:           now,
	}
	s.render(w, "ssh.html", view)
}

// handlePendingFragment sends the pending requests panel alone, for app.js to put in place of
// the one on the page when the queue changes.
func (s *Server) handlePendingFragment(w http.ResponseWriter, r *http.Request) {
	now := s.now()
	view := r.URL.Query().Get("view")
	if view != "ssh" {
		view = "overview"
	}
	focusID := strings.TrimSpace(r.URL.Query().Get("focus"))
	// Without the devices the panel still lists the requests, by node number.
	nodes, _ := s.hs.ListNodes(r.Context(), "")
	panel, _ := s.pendingPanel(view, focusID, nodes, s.grants.List(now), now)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.pages["ssh.html"].ExecuteTemplate(w, "pending-panel", panel); err != nil {
		s.logger.Error("render pending panel", "err", err)
	}
}

func (s *Server) handleLiveJSON(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := s.now()
	pend, pErr := s.pending.ListErr(now)
	state := "ok"
	switch {
	case !s.pending.Enabled():
		state = "off"
	case pErr != nil:
		state = "error"
	}
	gr := s.grants.List(now)
	nodes, nErr := s.hs.ListNodes(ctx, "")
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
	out := map[string]any{
		"pending_count": len(pend),
		"pending_ids":   strings.Join(ids, ","),
		"pending_rev":   pendingRev(s.enrichPending(pend, nodes, gr)),
		"pending_state": state,
		"grants_count":  len(gr),
	}
	// A failed node list is no "0 / 0 online": the counts are left out.
	if nErr == nil {
		out["nodes_total"] = len(nodes)
		out["nodes_online"] = online
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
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

	// The request as the queue knows it, for the decision log and the message.
	now := s.now()
	var row *PendingRow
	if nodes, err := s.hs.ListNodes(r.Context(), ""); err == nil {
		gr := s.grants.List(now)
		for _, req := range s.pending.List(now) {
			if req.ID == authID {
				rows := s.enrichPending([]pending.Request{req}, nodes, gr)
				row = &rows[0]
				break
			}
		}
	}
	what := "the request " + authID
	if row != nil {
		what = row.User + "@" + row.DstLabel + " from " + row.SrcLabel
		if row.SrcUser != "" {
			what += " (" + row.SrcUser + ")"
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
			s.redirectFlash(w, r, redirect, Flash{
				Kind: "warn",
				Text: fmt.Sprintf("Headscale did not take the decision on %s (%d): the request is no longer waiting, "+
					"or the client stopped waiting.", what, apiErr.StatusCode),
				Detail: "Nothing was decided. If the session is still wanted, start it again on the device.",
			})
			return
		}
		s.redirectFlash(w, r, redirect, Flash{
			Kind:   "danger",
			Text:   "Could not reach Headscale to decide on " + what + ": " + err.Error(),
			Detail: "The decision may not have arrived: check the list before trying again.",
		})
		return
	}
	action := "refused"
	f := Flash{
		Kind:   "ok",
		Text:   "Refused " + what + ".",
		Detail: "Nothing runs on the server.",
	}
	if approve {
		action = "approved"
		f.Text = "Approved " + what + "."
		f.Detail = "The session runs now; for the policy's check period that device may connect again without asking. " +
			"If this was not expected:"
		if row != nil {
			f.Links = append(f.Links, FlashLink{
				Href: s.cfg.BasePath + "/nodes/" + row.SrcNode + "#danger",
				Text: "Expire " + row.SrcLabel + " (it must sign in again)",
			})
			if row.Grant != nil {
				f.Links = append(f.Links, FlashLink{
					Href: s.cfg.BasePath + "/ssh#grants",
					Text: "Revoke the root grant on " + row.Grant.Host,
				})
			}
		} else {
			f.Links = append(f.Links, FlashLink{Href: s.cfg.BasePath + "/nodes", Text: "Find the device under Nodes and expire it"})
		}
	}
	d := pending.Decision{ID: authID, Action: action, By: person, At: now}
	if row != nil {
		d.SrcLabel, d.DstLabel, d.User = row.SrcLabel, row.DstLabel, row.User
	}
	if err := s.pending.Record(d); err != nil {
		s.logger.Warn("keep ssh decision", "err", err)
	}
	s.logger.Info("ssh decision", "person", person, "action", action, "auth_id", authID, "dst", d.DstLabel, "user", d.User)
	s.redirectFlash(w, r, redirect, f)
}
