package cli

import (
	"fmt"
	"runtime/debug"
	"strings"

	"github.com/spf13/cobra"
)

var (
	Version = "0.1.0-dev"
	Commit  = "none"
	Date    = "unknown"
)

func NewRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "coldproof",
		Short: "Audit AWS RDS/Aurora PostgreSQL Extended Support exposure and rehearse major upgrades",
		Long: `Coldproof scans AWS RDS PostgreSQL and Aurora PostgreSQL fleets to answer:
  1. How much delaying major-version upgrades costs (Extended Support & Multi-AZ/ACU math)
  2. Which databases to upgrade first (failed auto-upgrades, forced auto-upgrades, monthly burn)
  3. Valid target versions and isolated upgrade rehearsal readiness`,
		SilenceUsage: true,
	}

	bi, _ := debug.ReadBuildInfo()
	root.Version = resolveVersionString(Version, Commit, Date, bi)
	root.AddCommand(newScanCmd())
	return root
}

func resolveVersionString(ver, commit, date string, bi *debug.BuildInfo) string {
	v := strings.TrimSpace(ver)
	c := strings.TrimSpace(commit)
	d := strings.TrimSpace(date)

	if (v == "" || v == "0.1.0-dev") && bi != nil {
		if mv := strings.TrimSpace(bi.Main.Version); mv != "" && mv != "(devel)" {
			v = strings.TrimPrefix(mv, "v")
		}
		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.revision":
				if (c == "" || c == "none") && s.Value != "" {
					if len(s.Value) > 7 {
						c = s.Value[:7]
					} else {
						c = s.Value
					}
				}
			case "vcs.time":
				if (d == "" || d == "unknown") && s.Value != "" {
					d = s.Value
				}
			}
		}
	}

	if v == "" {
		v = "0.1.0-dev"
	}

	var meta []string
	if c != "" && c != "none" {
		meta = append(meta, "commit "+c)
	}
	if d != "" && d != "unknown" {
		meta = append(meta, "built "+d)
	}
	if len(meta) > 0 {
		return fmt.Sprintf("%s (%s)", v, strings.Join(meta, ", "))
	}
	return v
}
