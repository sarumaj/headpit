// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func appCSS(t *testing.T) string {
	t.Helper()
	data, err := staticFS.ReadFile("static/app.css")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// cssRule returns the declarations of the first rule whose selector list is exactly sel.
func cssRule(t *testing.T, css, sel string) string {
	t.Helper()
	m := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(sel) + `\s*\{([^}]*)\}`).FindStringSubmatch(css)
	if m == nil {
		t.Fatalf("app.css has no rule %q", sel)
	}
	return strings.Join(strings.Fields(m[1]), " ")
}

// The pages link the stylesheet and the script by their content's hash: after an upgrade a
// cached copy of the previous release's app.css (no [hidden] rule, no fieldset.plain) must not
// style the new pages, which showed the empty live-status notice and stacked the forms.
func TestStaticAssetsAreVersionedByContent(t *testing.T) {
	srv, _ := newTestServer(t, "file")
	page := get(t, srv, "/admin/")
	for _, name := range []string{"app.css", "app.js"} {
		m := regexp.MustCompile(`"(/admin/static/` + regexp.QuoteMeta(name) + `\?v=([0-9a-f]+))"`).FindStringSubmatch(page)
		if m == nil {
			t.Fatalf("the page does not link %s with a version", name)
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, m[1], nil))
		sum := sha256.Sum256(rec.Body.Bytes())
		if rec.Code != http.StatusOK || !strings.HasPrefix(hex.EncodeToString(sum[:]), m[2]) || len(m[2]) < 8 {
			t.Errorf("GET %s = %d; the version is not the served file's hash", m[1], rec.Code)
		}
	}
	if assetVersion("missing.css") != "" {
		t.Error("a missing asset has a version")
	}
}

// hidden must win over every component's display (.notice is a grid, .live-status a flex
// row, .count inline): one !important rule, and no other display declaration may be
// !important, or it could beat it.
func TestHiddenWinsOverDisplay(t *testing.T) {
	css := appCSS(t)
	if got := cssRule(t, css, "[hidden]"); got != "display: none !important;" {
		t.Errorf("[hidden] rule = %q", got)
	}
	if n := len(regexp.MustCompile(`display:[^;}]*!important`).FindAllString(css, -1)); n != 1 {
		t.Errorf("%d display declarations are !important, want only [hidden]'s", n)
	}
	srv, _ := newTestServer(t, "file")
	if page := get(t, srv, "/admin/"); !strings.Contains(page, `<p class="notice warn live-status" data-live-status role="status" hidden></p>`) {
		t.Error("the live-status notice is not rendered hidden")
	}
}

// The footer stays at the bottom of a short page: body is a full-height flex column and the
// main area grows.
func TestStickyFooter(t *testing.T) {
	css := appCSS(t)
	body := cssRule(t, css, "body")
	for _, want := range []string{"min-height: 100vh;", "min-height: 100dvh;", "display: flex;", "flex-direction: column;"} {
		if !strings.Contains(body, want) {
			t.Errorf("body rule lacks %q: %s", want, body)
		}
	}
	if page := cssRule(t, css, ".page"); !strings.Contains(page, "flex: 1 0 auto;") || !strings.Contains(page, "align-content: start;") {
		t.Errorf(".page does not grow from the top: %s", page)
	}
	srv, _ := newTestServer(t, "file")
	page := get(t, srv, "/admin/users")
	if !regexp.MustCompile(`(?s)<body[^>]*>.*<main id="main" class="page">.*</main>\s*<footer class="footer">.*</footer>\s*</body>`).MatchString(page) {
		t.Error("main.page and footer.footer are not the body's last two blocks")
	}
}

// The custom lifetime field is out of the way unless "Custom…" is chosen: a CSS rule hides it
// before the script runs (and without it); the script sets hidden and required with the choice.
func TestCustomLifetimeOnlyWithCustom(t *testing.T) {
	if !strings.Contains(appCSS(t), `.form-grid:has(select[data-custom-toggle] option[value="custom"]:not(:checked)) > #expires-custom { display: none; }`) {
		t.Error("no CSS rule hides the custom lifetime while another lifetime is chosen")
	}
	srv, _ := newTestServer(t, "file")
	page := get(t, srv, "/admin/keys")
	for _, want := range []string{`<div class="form-grid">`, `data-custom-toggle="expires-custom"`, `id="expires-custom"`, `data-required-when-shown`} {
		if !strings.Contains(page, want) {
			t.Errorf("keys page lacks %q", want)
		}
	}
	js, _ := staticFS.ReadFile("static/app.js")
	for _, want := range []string{`select[data-custom-toggle]`, `target.hidden = select.value !== "custom"`, `input.required = !target.hidden`, `addEventListener("change", sync)`} {
		if !strings.Contains(string(js), want) {
			t.Errorf("app.js lacks the custom toggle's %q", want)
		}
	}
}

// A hint inside a label in a .form-row lifts that control above the row's button; hints go
// below the row instead (or the fields sit in a top-aligned .form-grid).
func TestFormRowLabelsHaveNoHints(t *testing.T) {
	entries, err := templateFS.ReadDir("templates")
	if err != nil {
		t.Fatal(err)
	}
	row := regexp.MustCompile(`(?s)<(?:form|div) class="form-row"[^>]*>(.*?)</(?:form|div)>`)
	label := regexp.MustCompile(`(?s)<label class="field"[^>]*>(.*?)</label>`)
	hint := regexp.MustCompile(`(?s)<(?:input|select|textarea)\b.*class="small`)
	for _, e := range entries {
		data, _ := templateFS.ReadFile("templates/" + e.Name())
		for _, r := range row.FindAllStringSubmatch(string(data), -1) {
			for _, l := range label.FindAllStringSubmatch(r[1], -1) {
				if hint.MatchString(l[1]) {
					t.Errorf("%s: a .form-row label carries a hint below its control", e.Name())
				}
			}
		}
	}
}
