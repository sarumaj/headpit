// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"fmt"
	"html"
	"html/template"
	"strings"

	"rsc.io/qr"
)

// qrQuietZone is the white border a QR code needs around it, in modules.
const qrQuietZone = 4

// qrSVG draws text as a QR code in inline SVG: one path of dark modules on a white square,
// sized by CSS. Inline SVG needs no data: URL or script, so the strict CSP stays as it is; the
// colours are presentation attributes, not styles. label names it for screen readers.
func qrSVG(text, label string) (template.HTML, error) {
	code, err := qr.Encode(text, qr.M)
	if err != nil {
		return "", fmt.Errorf("encode QR code: %w", err)
	}
	var path strings.Builder
	for y := 0; y < code.Size; y++ {
		for x := 0; x < code.Size; x++ {
			if code.Black(x, y) {
				fmt.Fprintf(&path, "M%d %dh1v1h-1z", x+qrQuietZone, y+qrQuietZone)
			}
		}
	}
	side := code.Size + 2*qrQuietZone
	return template.HTML(fmt.Sprintf( //nolint:gosec // the label is escaped, the rest is numbers
		`<svg class="qr" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" role="img" aria-label="%s" shape-rendering="crispEdges">`+
			`<rect width="%d" height="%d" fill="#fff"/><path fill="#000" d="%s"/></svg>`,
		side, side, html.EscapeString(label), side, side, path.String(),
	)), nil
}
