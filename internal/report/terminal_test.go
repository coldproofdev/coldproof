package report

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/coldproofdev/coldproof/internal/pricing"
	"github.com/coldproofdev/coldproof/internal/scan"
)

func TestWriteTable_SurfacesBaselineFallbackRatesAndWarnings(t *testing.T) {
	rep := &scan.Report{
		GeneratedAt:    time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC),
		RegionsScanned: []string{"eu-west-1"},
		TotalTargets:   1,
		Warnings: []string{
			"eu-west-1 postgres: using documented US baseline Extended Support fallback rates (regional AWS Price List rates were unavailable or --offline-rates was set)",
		},
		Findings: []scan.TargetFinding{
			{
				PriorityRank:            1,
				PriorityTier:            scan.PriorityP1High,
				Region:                  "eu-west-1",
				Identifier:              "eu-orders-pg14",
				Engine:                  "postgres",
				EngineVersion:           "14.25",
				State:                   scan.StateEnabledApproachingEOL,
				ActiveMonthlyUSD:        0,
				ProjectedYr12MonthlyUSD: 146.00,
				ExposureCondition:       "projected_at_eol",
				RateSource:              pricing.SourceBaselineFallback,
				TargetEligibilityKnown:  true,
				ValidMajorTargets:       []string{"17.12"},
			},
		},
	}

	var buf bytes.Buffer
	if err := WriteTable(&buf, rep); err != nil {
		t.Fatalf("WriteTable failed: %v", err)
	}
	out := buf.String()

	if strings.Contains(out, "derived from live AWS Price List rates") {
		t.Errorf("terminal footer falsely attributed fallback estimate to live AWS Price List rates:\n%s", out)
	}
	if !strings.Contains(out, "us-fallback") || !strings.Contains(out, "documented US baseline Extended Support fallback rates") {
		t.Errorf("expected explicit us-fallback column and footer/warning note in terminal output:\n%s", out)
	}
}

func TestWriteTable_SurfacesIncompleteTotalsAndDegradedEventCoverage(t *testing.T) {
	rep := &scan.Report{
		GeneratedAt:           time.Date(2026, 12, 26, 14, 0, 0, 0, time.UTC),
		RegionsScanned:        []string{"us-east-1"},
		TotalTargets:          1,
		IncompleteTotals:      true,
		UnknownLifecycleCount: 1,
		RegionCoverage: []scan.RegionCoverage{
			{
				Region:         "us-east-1",
				Events:         "missing",
				Lifecycles:     "fallback",
				EngineVersions: "partial",
			},
		},
		Findings: []scan.TargetFinding{
			{
				PriorityRank:      1,
				PriorityTier:      scan.PriorityP2Medium,
				Region:            "us-east-1",
				Identifier:        "mystery-pg99",
				Engine:            "postgres",
				EngineVersion:     "99.1",
				State:             scan.StateLifecycleUnknown,
				ExposureCondition: "unknown_lifecycle",
				RateSource:        pricing.SourceBaselineFallback,
			},
		},
	}

	var buf bytes.Buffer
	if err := WriteTable(&buf, rep); err != nil {
		t.Fatalf("WriteTable failed: %v", err)
	}
	out := buf.String()

	for _, must := range []string{
		"[INCOMPLETE: 1 database(s) have unknown lifecycle dates]",
		"[INCOMPLETE: event coverage us-east-1=missing]",
		"Degraded Metadata Coverage:",
		"us-east-1: events=missing, lifecycles=fallback, engine_versions=partial",
		"LIFECYCLE_UNKNOWN",
	} {
		if !strings.Contains(out, must) {
			t.Errorf("missing %q in terminal output:\n%s", must, out)
		}
	}
}

func TestWriteTable_WrapsLongWarnings(t *testing.T) {
	rep := &scan.Report{
		GeneratedAt:    time.Date(2026, 12, 26, 14, 0, 0, 0, time.UTC),
		RegionsScanned: []string{"us-west-2"},
		TotalTargets:   1,
		Warnings: []string{
			"us-west-2 aurora-postgresql 13: AWS Price List has no exact major-13 SKU for USW2-ExtendedSupport:Yr3:AuroraPostgreSQL12; used cross-major proxy SKU(s) (verify regional equivalence)",
		},
		Findings: []scan.TargetFinding{
			{
				PriorityRank:      1,
				PriorityTier:      scan.PriorityP1High,
				Region:            "us-west-2",
				Identifier:        "metrics-asv2",
				Engine:            "aurora-postgresql",
				EngineVersion:     "13.18",
				State:             scan.StateEnabledActiveSurcharge,
				ExposureCondition: "active",
				RateSource:        pricing.SourcePriceListAPI,
			},
		},
	}

	var buf bytes.Buffer
	if err := WriteTable(&buf, rep); err != nil {
		t.Fatalf("WriteTable failed: %v", err)
	}
	inWarnings := false
	for _, line := range strings.Split(buf.String(), "\n") {
		if line == "Warnings:" {
			inWarnings = true
			continue
		}
		if inWarnings && line != "" && len(line) > 126 {
			t.Errorf("warning line exceeded 126 chars (%d): %q", len(line), line)
		}
	}
}

func TestWriteTableShowsWarningsAndCoverageWithNoDatabases(t *testing.T) {
	rep := &scan.Report{
		RegionsScanned: []string{"us-east-1"},
		RegionCoverage: []scan.RegionCoverage{{Region: "us-east-1", Events: "missing", Lifecycles: "complete", EngineVersions: "complete"}},
		Warnings:       []string{"us-east-1: rds:DescribeEvents failed"},
	}
	var buf bytes.Buffer
	if err := WriteTable(&buf, rep); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"No RDS PostgreSQL", "Degraded Metadata Coverage", "events=missing", "Warnings:", "rds:DescribeEvents failed"} {
		if !strings.Contains(out, want) {
			t.Errorf("empty-fleet table is missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "PRIORITIZED UPGRADE ORDER") {
		t.Errorf("empty-fleet table should not print the ranked table header")
	}
}

func TestWriteTableUpgradeFailureSummaryLine(t *testing.T) {
	var buf bytes.Buffer
	rep := &scan.Report{
		RegionsScanned:                     []string{"us-east-1"},
		RecentUpgradeFailureCount:          3,
		ExtendedSupportUpgradeFailureCount: 2,
		InferredAutoUpgradeFailureCount:    1,
	}
	if err := WriteTable(&buf, rep); err != nil {
		t.Fatal(err)
	}
	want := "Upgrade failures in Ext. Support:   2 database(s) (1 likely AWS forced upgrade, inferred from timing; 3 recent major upgrade failures in total)"
	if !strings.Contains(buf.String(), want) {
		t.Errorf("summary line missing.\nwant: %s\ngot:\n%s", want, buf.String())
	}
	if strings.Contains(buf.String(), "stated automatic by RDS") {
		t.Errorf("must not mention RDS-stated automatic failures when there are none")
	}
}
