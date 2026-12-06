// SPDX-License-Identifier: GPL-3.0-or-later

package grants

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestGrantListRevoke(t *testing.T) {
	dir := t.TempDir()
	grantsDir := filepath.Join(dir, "grants")
	settingsFile := filepath.Join(dir, "policy-settings.json")
	if err := os.WriteFile(settingsFile, []byte(`{"hosts":["photos","cloud"],"max_minutes":60}`), 0o644); err != nil {
		t.Fatal(err)
	}

	store := NewStore(grantsDir, settingsFile)
	now := time.Date(2026, 12, 6, 20, 0, 0, 0, time.UTC)

	if _, err := store.Grant("unknown", 15, "dawid", now); err == nil {
		t.Fatal("expected error for unknown host")
	}
	if _, err := store.Grant("photos", 90, "dawid", now); err == nil {
		t.Fatal("expected error for duration above max_minutes")
	}
	if _, err := store.Grant("photos", 0, "dawid", now); err == nil {
		t.Fatal("expected error for non-positive duration")
	}

	g, err := store.Grant("photos", 30, "dawid", now)
	if err != nil {
		t.Fatalf("Grant failed: %v", err)
	}
	if g.Host != "photos" || g.By != "dawid" {
		t.Fatalf("unexpected grant: %+v", g)
	}

	list := store.List(now.Add(5 * time.Minute))
	if len(list) != 1 || list[0].Host != "photos" {
		t.Fatalf("expected 1 active grant, got %+v", list)
	}
	if expired := store.List(now.Add(31 * time.Minute)); len(expired) != 0 {
		t.Fatalf("expected grant to expire, got %+v", expired)
	}

	if err := store.Revoke("photos"); err != nil {
		t.Fatalf("Revoke failed: %v", err)
	}
	if err := store.Revoke("photos"); err != nil {
		t.Fatalf("second Revoke should be idempotent: %v", err)
	}
	if list := store.List(now); len(list) != 0 {
		t.Fatalf("expected empty grants after revoke, got %+v", list)
	}
}
