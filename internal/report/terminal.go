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

type errWriter struct {
	w   io.Writer
	err error
}

func (ew *errWriter) Write(p []byte) (int, error) {
	if ew.err != nil {
		return 0, ew.err
	}
	n, err := ew.w.Write(p)
	if err != nil {
		ew.err = err
	}
	return n, err
}

func (ew *errWriter) printf(format string, args ...any) {
	if ew.err != nil {
		return
	}
	_, ew.err = fmt.Fprintf(ew.w, format, args...)
}

func (ew *errWriter) println(args ...any) {
	if ew.err != nil {
		return
	}
	_, ew.err = fmt.Fprintln(ew.w, args...)
}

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
	ew := &errWriter{w: w}
	ew.printf("COLDPROOF POSTGRESQL UPGRADE & EXTENDED SUPPORT AUDIT (%s)\n", rep.GeneratedAt.Format("2006-01-02 15:04 UTC"))
	ew.printf("Regions scanned: %s | Databases evaluated: %d\n\n", strings.Join(rep.RegionsScanned, ", "), rep.TotalTargets)

	ew.printf("1. COST & OPERATIONAL RISK SUMMARY\n")
	burnNote := ""
	if rep.IncompleteTotals {
		burnNote = fmt.Sprintf(" [INCOMPLETE: %d database(s) have unknown lifecycle dates]", rep.UnknownLifecycleCount)
	}
	ew.printf("   Active Extended Support burn:       $%.2f / month ($%.2f / year)%s\n", rep.ActiveMonthlyBurnUSD, rep.ActiveAnnualBurnUSD, burnNote)
	ew.printf("   Additional burn starting <=90 days: +$%.2f / month (new enrollments & Year-3 step-ups)%s\n", rep.Upcoming90dMonthlyUSD, burnNote)
	ew.printf("   Forced AWS auto-upgrade exposure:   %d database(s) (Extended Support disabled, <=180d or past EOL)\n", rep.ForcedUpgradeRiskCount)

	var missingEvtRegions []string
	for _, cov := range rep.RegionCoverage {
		if cov.Events != "" && cov.Events != "complete" {
			missingEvtRegions = append(missingEvtRegions, fmt.Sprintf("%s=%s", cov.Region, cov.Events))
		}
	}
	evtNote := ""
	if len(missingEvtRegions) > 0 {
		evtNote = fmt.Sprintf(" [INCOMPLETE: event coverage %s]", strings.Join(missingEvtRegions, ", "))
	}
	failParts := []string{fmt.Sprintf("%d recent major upgrade failures in total", rep.RecentUpgradeFailureCount)}
	if rep.InferredAutoUpgradeFailureCount > 0 {
		failParts = append([]string{fmt.Sprintf("%d likely AWS forced upgrade, inferred from timing", rep.InferredAutoUpgradeFailureCount)}, failParts...)
	}
	if rep.FailedAutoUpgradeCount > 0 {
		failParts = append([]string{fmt.Sprintf("%d stated automatic by RDS", rep.FailedAutoUpgradeCount)}, failParts...)
	}
	ew.printf("   Upgrade failures in Ext. Support:   %d database(s) (%s)%s\n\n", rep.ExtendedSupportUpgradeFailureCount, strings.Join(failParts, "; "), evtNote)

	if len(rep.Findings) == 0 {
		ew.println("No RDS PostgreSQL or Aurora PostgreSQL resources found in scanned regions.")
	} else if err := writeFindingsTable(ew, rep); err != nil {
		return err
	}

	var degradedCov []scan.RegionCoverage
	for _, cov := range rep.RegionCoverage {
		if (cov.Events != "" && cov.Events != "complete") ||
			(cov.Lifecycles != "" && cov.Lifecycles != "complete") ||
			(cov.EngineVersions != "" && cov.EngineVersions != "complete") {
			degradedCov = append(degradedCov, cov)
		}
	}
	if len(degradedCov) > 0 {
		ew.println("\nDegraded Metadata Coverage:")
		for _, cov := range degradedCov {
			ew.printf("  ! %s: events=%s, lifecycles=%s, engine_versions=%s\n", cov.Region, cov.Events, cov.Lifecycles, cov.EngineVersions)
		}
	}

	if len(rep.Warnings) > 0 {
		ew.println("\nWarnings:")
		for _, warn := range rep.Warnings {
			for _, line := range wrapWarningLine(warn, 126) {
				ew.println(line)
			}
		}
	}
	return ew.err
}

// writeFindingsTable prints the ranked table and its notes.
func writeFindingsTable(ew *errWriter, rep *scan.Report) error {

	usedFallback := false
	usedLiveAPI := false
	for _, f := range rep.Findings {
		if f.RateSource == pricing.SourcePriceListAPI {
			usedLiveAPI = true
		} else {
			usedFallback = true
		}
	}

	ew.printf("2. PRIORITIZED UPGRADE ORDER & TARGETS\n")
	tw := tabwriter.NewWriter(ew, 0, 4, 2, ' ', 0)
	tew := &errWriter{w: tw}
	tew.println("RANK\tPRIORITY\tREGION\tIDENTIFIER\tENGINE\tSTATE\tACTIVE/MO\tPROJ YR1-2/MO\tRATE SRC\tCUSTOM PG\tTARGETS")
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
		tew.printf(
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
	if tew.err != nil {
		return tew.err
	}
	if err := tw.Flush(); err != nil {
		return err
	}

	ew.println("\nNotes:")
	switch {
	case usedFallback && !usedLiveAPI:
		ew.println("  - Costs use documented US baseline Extended Support fallback rates (us-fallback);")
		ew.println("    regional AWS Price List rates may differ.")
	case usedFallback && usedLiveAPI:
		ew.println("  - Costs mix live AWS Price List rates (price-list) and documented US baseline")
		ew.println("    Extended Support fallback rates (us-fallback / partial-fallback).")
	default:
		ew.println("  - Costs are estimates derived from live AWS Price List rates (Multi-AZ standbys")
		ew.println("    and per-instance Aurora Serverless v2 ACUs included).")
	}
	ew.println("  - * marks conditional exposure on opted-out databases (charged only if AWS")
	ew.println("    automatic upgrade fails and rolls back into Extended Support).")
	ew.println("  - Test databases with a failed upgrade and opted-out near-EOL databases on a")
	ew.println("    snapshot copy before AWS maintenance windows.")
	return ew.err
}

func wrapWarningLine(warn string, maxWidth int) []string {
	const (
		firstPrefix = "  ! "
		contPrefix  = "    "
	)
	words := strings.Fields(warn)
	if len(words) == 0 {
		return nil
	}
	var lines []string
	cur := firstPrefix + words[0]
	for _, w := range words[1:] {
		if len(cur)+1+len(w) <= maxWidth {
			cur += " " + w
		} else {
			lines = append(lines, cur)
			cur = contPrefix + w
		}
	}
	lines = append(lines, cur)
	return lines
}
