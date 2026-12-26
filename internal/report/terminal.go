package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/coldproofdev/coldproof/internal/scan"
)

// WriteJSON serializes the scan report as indented JSON.
func WriteJSON(w io.Writer, rep *scan.Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}

// WriteTable prints an executive summary and upgrade-priority-ranked table answering:
// 1. How much delaying upgrades costs
// 2. Which databases to upgrade first
// 3. Upgrade targets & forced-upgrade exposure
func WriteTable(w io.Writer, rep *scan.Report) error {
	fmt.Fprintf(w, "COLDPROOF POSTGRESQL UPGRADE & EXTENDED SUPPORT AUDIT (%s)\n", rep.GeneratedAt.Format("2006-01-02 15:04 UTC"))
	fmt.Fprintf(w, "Regions scanned: %s | Databases evaluated: %d\n\n", strings.Join(rep.RegionsScanned, ", "), rep.TotalTargets)

	fmt.Fprintf(w, "1. COST & OPERATIONAL RISK SUMMARY\n")
	fmt.Fprintf(w, "   Active Extended Support burn:       $%.2f / month ($%.2f / year)\n", rep.ActiveMonthlyBurnUSD, rep.ActiveAnnualBurnUSD)
	fmt.Fprintf(w, "   Additional burn starting <=90 days: +$%.2f / month (new enrollments & Year-3 2x step-ups)\n", rep.Upcoming90dMonthlyUSD)
	fmt.Fprintf(w, "   Forced AWS auto-upgrade exposure:   %d database(s) (Extended Support disabled)\n", rep.ForcedUpgradeRiskCount)
	fmt.Fprintf(w, "   Failed automatic upgrade rollbacks: %d database(s) (%d total recent upgrade failures)\n\n", rep.FailedAutoUpgradeCount, rep.RecentUpgradeFailureCount)

	if len(rep.Findings) == 0 {
		fmt.Fprintln(w, "No RDS PostgreSQL or Aurora PostgreSQL resources found in scanned regions.")
		return nil
	}

	fmt.Fprintf(w, "2. PRIORITIZED UPGRADE ORDER & TARGETS\n")
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "RANK\tPRIORITY\tREGION\tIDENTIFIER\tENGINE\tSTATE\tACTIVE/MO\tPROJ YR1-2/MO\tCUSTOM PG\tTARGETS")
	for _, f := range rep.Findings {
		targets := "unknown"
		if f.TargetEligibilityKnown {
			if len(f.ValidMajorTargets) > 0 {
				targets = strings.Join(f.ValidMajorTargets, ",")
			} else {
				targets = "none"
			}
		}
		customPG := "no"
		if f.CustomParameterGroup {
			customPG = "yes"
		}
		projLabel := fmt.Sprintf("$%.2f", f.ProjectedYr12MonthlyUSD)
		if f.ExposureCondition == "conditional_if_auto_upgrade_fails" {
			projLabel += "*"
		}
		fmt.Fprintf(
			tw,
			"#%d\t%s\t%s\t%s\t%s %s\t%s\t$%.2f\t%s\t%s\t%s\n",
			f.PriorityRank,
			f.PriorityTier,
			f.Region,
			f.Identifier,
			f.Engine,
			f.EngineVersion,
			f.State,
			f.ActiveMonthlyUSD,
			projLabel,
			customPG,
			targets,
		)
	}
	if err := tw.Flush(); err != nil {
		return err
	}

	fmt.Fprintln(w, "\nNotes:")
	fmt.Fprintln(w, "  - Costs are estimates derived from AWS Price List rates (Multi-AZ standbys & per-instance Aurora Serverless v2 ACUs included).")
	fmt.Fprintln(w, "  - * indicates conditional exposure on opted-out databases (charged only if AWS automatic upgrade fails and rolls back into Extended Support).")
	fmt.Fprintln(w, "  - Databases with FAILED_AUTO_UPGRADE or Extended Support disabled near EOL require immediate rehearsal before AWS maintenance windows.")

	if len(rep.Warnings) > 0 {
		fmt.Fprintln(w, "\nWarnings:")
		for _, warn := range rep.Warnings {
			fmt.Fprintf(w, "  ! %s\n", warn)
		}
	}
	return nil
}
