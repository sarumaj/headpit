package web

import (
	"testing"
	"time"
)

// A duration keeps its minutes under two days and its hours under a week, so "time left" is never
// an hour short (1 h 59 min read as "1h").
func TestHumanDuration(t *testing.T) {
	for _, c := range []struct {
		d    time.Duration
		want string
	}{
		{30 * time.Second, "30s"},
		{59 * time.Minute, "59m"},
		{time.Hour, "1h"},
		{time.Hour + 59*time.Minute + 30*time.Second, "1h 59m"},
		{2 * time.Hour, "2h"},
		{47*time.Hour + 5*time.Minute, "47h 5m"},
		{48 * time.Hour, "2d"},
		{3*24*time.Hour + 5*time.Hour + 40*time.Minute, "3d 5h"},
		{9*24*time.Hour + 5*time.Hour, "9d"},
		{-(time.Hour + 30*time.Minute), "1h 30m"},
	} {
		if got := humanDuration(c.d); got != c.want {
			t.Errorf("humanDuration(%v) = %q, want %q", c.d, got, c.want)
		}
	}
}
