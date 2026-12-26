package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/coldproofdev/coldproof/internal/pricing"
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
	fmt.Fprintf(w, "   Additional burn starting <=90 days: +$%.2f / month (new enrollments & Year-3 step-ups)\n", rep.Upcoming90dMonthlyUSD)
	fmt.Fprintf(w, "   Forced AWS auto-upgrade exposure:   %d database(s) (Extended Support disabled, <=180d or past EOL)\n", rep.ForcedUpgradeRiskCount)
	fmt.Fprintf(w, "   Failed automatic upgrade rollbacks: %d database(s) (%d total recent major upgrade failures)\n\n", rep.FailedAutoUpgradeCount, rep.RecentUpgradeFailureCount)

	if len(rep.Findings) == 0 {
		fmt.Fprintln(w, "No RDS PostgreSQL or Aurora PostgreSQL resources found in scanned regions.")
		return nil
	}

	usedFallback := false
	usedLiveAPI := false
	for _, f := range rep.Findings {
		if f.RateSource == pricing.SourcePriceListAPI {
			usedLiveAPI = true
		} else {
			usedFallback = true
		}
	}

	fmt.Fprintf(w, "2. PRIORITIZED UPGRADE ORDER & TARGETS\n")
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "RANK\tPRIORITY\tREGION\tIDENTIFIER\tENGINE\tSTATE\tACTIVE/MO\tPROJ YR1-2/MO\tRATE SRC\tCUSTOM PG\tTARGETS")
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
		rateSrcLabel := "price-list"
		if f.RateSource == pricing.SourceBaselineFallback {
			rateSrcLabel = "us-fallback"
		} else if f.RateSource != pricing.SourcePriceListAPI {
			rateSrcLabel = "partial-fallback"
		}
		fmt.Fprintf(
			tw,
			"#%d\t%s\t%s\t%s\t%s %s\t%s\t$%.2f\t%s\t%s\t%s\t%s\n",
			f.PriorityRank,
			f.PriorityTier,
			f.Region,
			f.Identifier,
			f.Engine,
			f.EngineVersion,
			f.State,
			f.ActiveMonthlyUSD,
			projLabel,
			rateSrcLabel,
			customPG,
			targets,
		)
	}
	if err := tw.Flush(); err != nil {
		return err
	}

	fmt.Fprintln(w, "\nNotes:")
	switch {
	case usedFallback && !usedLiveAPI:
		fmt.Fprintln(w, "  - Costs use documented US baseline Extended Support fallback rates (us-fallback); regional AWS Price List rates may differ.")
	case usedFallback && usedLiveAPI:
		fmt.Fprintln(w, "  - Costs mix live AWS Price List rates (price-list) and documented US baseline fallback rates (us-fallback / partial-fallback).")
	default:
		fmt.Fprintln(w, "  - Costs are estimates derived from live AWS Price List rates (Multi-AZ standbys & per-instance Aurora Serverless v2 ACUs included).")
	}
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
