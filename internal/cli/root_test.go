package cli

import (
	"bytes"
	"runtime/debug"
	"strings"
	"testing"
)

func TestResolveVersionString(t *testing.T) {
	t.Run("goreleaser ldflags override", func(t *testing.T) {
		got := resolveVersionString("0.1.0", "abc1234", "2026-12-26T16:00:00Z", nil)
		want := "0.1.0 (commit abc1234, built 2026-12-26T16:00:00Z)"
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("go install module build info fallback", func(t *testing.T) {
		bi := &debug.BuildInfo{
			Main: debug.Module{
				Path:    "github.com/coldproofdev/coldproof",
				Version: "v0.1.0",
			},
			Settings: []debug.BuildSetting{
				{Key: "vcs.revision", Value: "1234567890abcdef"},
				{Key: "vcs.time", Value: "2026-12-26T15:00:00Z"},
			},
		}
		got := resolveVersionString("0.1.0-dev", "none", "unknown", bi)
		want := "0.1.0 (commit 1234567, built 2026-12-26T15:00:00Z)"
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("local dev build without module tag", func(t *testing.T) {
		bi := &debug.BuildInfo{
			Main: debug.Module{Version: "(devel)"},
		}
		got := resolveVersionString("0.1.0-dev", "none", "unknown", bi)
		if got != "0.1.0-dev" {
			t.Fatalf("got %q, want 0.1.0-dev", got)
		}
	})

	t.Run("root command --version flag", func(t *testing.T) {
		cmd := NewRootCmd()
		var buf bytes.Buffer
		cmd.SetOut(&buf)
		cmd.SetArgs([]string{"--version"})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("Execute(--version) failed: %v", err)
		}
		if !strings.Contains(buf.String(), "coldproof version") {
			t.Fatalf("unexpected --version output: %q", buf.String())
		}
	})
}
