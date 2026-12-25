// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"strings"
	"testing"
)

func TestQRSVG(t *testing.T) {
	svg, err := qrSVG("Tailscale server: https://mesh.example.org\nAuth key: hskey-auth-secret", `server "and" key`)
	if err != nil {
		t.Fatal(err)
	}
	s := string(svg)
	for _, want := range []string{`<svg class="qr"`, `role="img"`, `aria-label="server &#34;and&#34; key"`, `fill="#fff"`, `<path fill="#000" d="M`} {
		if !strings.Contains(s, want) {
			t.Errorf("QR SVG lacks %q", want)
		}
	}
	if strings.Contains(s, "hskey") || strings.Contains(s, "style=") {
		t.Error("the SVG holds the text or an inline style")
	}
}
