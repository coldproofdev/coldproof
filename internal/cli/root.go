package cli

import (
	"github.com/spf13/cobra"
)

const Version = "0.1.0-dev"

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

	root.Version = Version
	root.AddCommand(newScanCmd())
	return root
}
