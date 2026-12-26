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
