// SPDX-License-Identifier: GPL-3.0-or-later

package pending

import (
	"path/filepath"
	"testing"
	"time"
)

func TestParseAndDecide(t *testing.T) {
	now := time.Date(2026, 12, 6, 20, 30, 0, 0, time.UTC)
	log := "" +
		"2026-12-06T20:05:00Z INF SSH check pending auth_id=hskey-authreq-oldone123 dst_node_id=2 local_user=debug src_node_id=9\n" +
		"2026-12-06T20:25:00Z INF SSH check pending auth_id=hskey-authreq-first1234 dst_node_id=2 local_user=debug src_node_id=9\n" +
		"2026-12-06T20:28:30Z INF SSH check pending auth_id=hskey-authreq-second567 dst_node_id=3 local_user=root src_node_id=9\n" +
		"2026-12-06T20:29:00Z INF SSH check pending auth_id=not-an-id dst_node_id=3 local_user=root src_node_id=9\n"

	tr := NewTracker("/unused", 15*time.Minute)
	reqs := tr.Parse(log, now)
	if len(reqs) != 2 {
		t.Fatalf("got %d requests, want 2: %+v", len(reqs), reqs)
	}
	if reqs[0].ID != "hskey-authreq-second567" || reqs[0].User != "root" || reqs[0].DstNode != "3" {
		t.Errorf("unexpected newest request: %+v", reqs[0])
	}
	if reqs[1].ID != "hskey-authreq-first1234" {
		t.Errorf("unexpected second request: %+v", reqs[1])
	}

	_ = tr.Record(Decision{
		ID:       "hskey-authreq-second567",
		Action:   "approved",
		By:       "dawid",
		At:       now,
		DstLabel: "photos",
		User:     "root",
	})
	reqs = tr.Parse(log, now)
	if len(reqs) != 1 || reqs[0].ID != "hskey-authreq-first1234" {
		t.Fatalf("decided request was not filtered out: %+v", reqs)
	}
	recent := tr.Recent()
	if len(recent) != 1 || recent[0].By != "dawid" {
		t.Fatalf("unexpected recent decisions: %+v", recent)
	}
}

func TestDecisionsSurviveARestart(t *testing.T) {
	now := time.Date(2026, 12, 6, 20, 30, 0, 0, time.UTC)
	state := filepath.Join(t.TempDir(), "decisions.json")
	log := "2026-12-06T20:25:00Z INF SSH check pending auth_id=hskey-authreq-first1234 dst_node_id=2 local_user=debug src_node_id=9\n"

	before := NewTracker("/unused", 15*time.Minute)
	if err := before.Persist(state, now); err != nil {
		t.Fatalf("Persist without a file: %v", err)
	}
	if err := before.Record(Decision{ID: "hskey-authreq-first1234", Action: "approved", By: "dawid", At: now}); err != nil {
		t.Fatalf("Record: %v", err)
	}

	after := NewTracker("/unused", 15*time.Minute)
	if err := after.Persist(state, now.Add(time.Minute)); err != nil {
		t.Fatalf("Persist: %v", err)
	}
	if reqs := after.Parse(log, now); len(reqs) != 0 {
		t.Errorf("a session decided before the restart waits again: %+v", reqs)
	}
	if recent := after.Recent(); len(recent) != 1 || recent[0].By != "dawid" {
		t.Errorf("Recent after the restart = %+v", recent)
	}

	// A day later the decision is forgotten.
	later := NewTracker("/unused", 15*time.Minute)
	if err := later.Persist(state, now.Add(25*time.Hour)); err != nil || len(later.Recent()) != 0 {
		t.Errorf("old decisions kept: %+v, %v", later.Recent(), err)
	}
}
