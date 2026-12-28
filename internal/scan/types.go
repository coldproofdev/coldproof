package scan

import (
	"fmt"
	"time"

	"github.com/coldproofdev/coldproof/internal/pricing"
)

// LifecycleState represents the Extended Support & forced-upgrade classification.
type LifecycleState string

const (
	StateFailedAutoUpgrade      LifecycleState = "FAILED_AUTO_UPGRADE"
	StateExtendedUpgradeFailed  LifecycleState = "EXTENDED_SUPPORT_UPGRADE_FAILED"
	StateDisabledUpgradePending LifecycleState = "DISABLED_UPGRADE_PENDING"
	StateDisabledApproachingEOL LifecycleState = "DISABLED_APPROACHING_EOL"
	StateEnabledActiveSurcharge LifecycleState = "ENABLED_IN_EXTENDED_SUPPORT"
	StateEnabledApproachingEOL  LifecycleState = "ENABLED_APPROACHING_EOL"
	StateStandardSupport        LifecycleState = "STANDARD_SUPPORT"
	StateLifecycleUnknown       LifecycleState = "LIFECYCLE_UNKNOWN"
)

type PriorityTier string

const (
	PriorityP0Critical PriorityTier = "P0-CRITICAL"
	PriorityP1High     PriorityTier = "P1-HIGH"
	PriorityP2Medium   PriorityTier = "P2-MEDIUM"
	PriorityP3Low      PriorityTier = "P3-LOW"
)

// MajorLifecycle captures authoritative AWS dates from DescribeDBMajorEngineVersions.
type MajorLifecycle struct {
	Engine                   string     `json:"engine"`
	MajorVersion             string     `json:"major_version"`
	StandardSupportEndDate   *time.Time `json:"standard_support_end_date,omitempty"`
	ExtendedSupportStartDate *time.Time `json:"extended_support_start_date,omitempty"`
	ExtendedSupportEndDate   *time.Time `json:"extended_support_end_date,omitempty"`
	Year3StartDate           *time.Time `json:"year_3_start_date,omitempty"`
}

// RegionCoverage reports auxiliary read-only API completeness per scanned region.
type RegionCoverage struct {
	Region         string `json:"region"`
	Events         string `json:"events"`          // "complete" | "partial" | "missing"
	Lifecycles     string `json:"lifecycles"`      // "complete" | "partial_fallback" | "fallback"
	EngineVersions string `json:"engine_versions"` // "complete" | "partial" | "missing"
}

// TargetFinding represents one logical database unit evaluated by coldproof scan.
type TargetFinding struct {
	PriorityRank    int          `json:"priority_rank"`
	PriorityTier    PriorityTier `json:"priority_tier"`
	PriorityScore   float64      `json:"priority_score"`
	PriorityReasons []string     `json:"priority_reasons"`

	Region               string  `json:"region"`
	Identifier           string  `json:"identifier"`
	ResourceKind         string  `json:"resource_kind"` // "rds-instance" | "aurora-cluster" | "rds-multiaz-cluster"
	Engine               string  `json:"engine"`        // "postgres" | "aurora-postgresql"
	EngineVersion        string  `json:"engine_version"`
	MajorVersion         string  `json:"major_version"`
	InstanceClassSummary string  `json:"instance_class_summary"`
	MultiAZ              bool    `json:"multi_az"`
	BilledNodeCount      int     `json:"billed_node_count"`
	TotalBilledVCPUs     int     `json:"total_billed_vcpus,omitempty"`
	TotalEstimatedACUs   float64 `json:"total_estimated_acus,omitempty"`
	ACUSource            string  `json:"acu_source,omitempty"`

	EngineLifecycleSupport string         `json:"engine_lifecycle_support"`
	State                  LifecycleState `json:"state"`
	StateSummary           string         `json:"state_summary"`
	StandardSupportEnd     *time.Time     `json:"standard_support_end,omitempty"`
	DaysUntilStandardEOL   int            `json:"days_until_standard_eol"`
	Year3SupportStart      *time.Time     `json:"year_3_support_start,omitempty"`
	DaysUntilYear3         int            `json:"days_until_year_3,omitempty"`

	ActiveMonthlyUSD           float64                `json:"active_monthly_usd"`
	ActiveAnnualUSD            float64                `json:"active_annual_usd"`
	ProjectedYr12MonthlyUSD    float64                `json:"projected_yr1_2_monthly_usd"`
	ProjectedYr3MonthlyUSD     float64                `json:"projected_yr3_monthly_usd"`
	Upcoming90dDeltaMonthlyUSD float64                `json:"upcoming_90d_delta_monthly_usd"`
	ExposureCondition          string                 `json:"exposure_condition"` // "active", "projected_at_eol", "conditional_if_auto_upgrade_fails", or "unknown_lifecycle"
	RateSource                 string                 `json:"rate_source"`
	RateProvenance             pricing.RateProvenance `json:"rate_provenance"`

	CustomParameterGroup   bool       `json:"custom_parameter_group"`
	ParameterGroupNames    []string   `json:"parameter_group_names,omitempty"`
	ReadReplicaCount       int        `json:"read_replica_count"`
	PendingEngineVersion   string     `json:"pending_engine_version,omitempty"`
	RecentFailedUpgradeEvt string     `json:"recent_failed_upgrade_event,omitempty"`
	RecentFailedUpgradeAt  *time.Time `json:"recent_failed_upgrade_at,omitempty"`
	// RecentUpgradeFailureOrigin comes from the RDS event text only. Documented RDS events do not say
	// who started an upgrade, so real failures are "unknown".
	RecentUpgradeFailureOrigin string `json:"recent_upgrade_failure_origin,omitempty"` // "automatic" | "manual" | "unknown"
	// RecentUpgradeFailureOriginInferred is "likely_automatic" when the origin is unknown and the failure
	// happened within 30 days after standard support ended. It is inferred from timing.
	RecentUpgradeFailureOriginInferred string   `json:"recent_upgrade_failure_origin_inferred,omitempty"`
	TargetEligibilityKnown             bool     `json:"target_eligibility_known"`
	ValidMajorTargets                  []string `json:"valid_major_targets,omitempty"`
	RehearsalSupported                 bool     `json:"rehearsal_supported"` // true for rds-instance (planned v0.2 scope)
}

// Report is the top-level structured output of coldproof scan.
type Report struct {
	GeneratedAt               time.Time        `json:"generated_at"`
	RegionsScanned            []string         `json:"regions_scanned"`
	RegionCoverage            []RegionCoverage `json:"region_coverage,omitempty"`
	TotalTargets              int              `json:"total_targets"`
	IncompleteTotals          bool             `json:"incomplete_totals"`
	UnknownLifecycleCount     int              `json:"unknown_lifecycle_count"`
	ActiveMonthlyBurnUSD      float64          `json:"active_monthly_burn_usd"`
	ActiveAnnualBurnUSD       float64          `json:"active_annual_burn_usd"`
	Upcoming90dMonthlyUSD     float64          `json:"upcoming_90d_monthly_usd"`
	ForcedUpgradeRiskCount    int              `json:"forced_upgrade_risk_count"`
	FailedAutoUpgradeCount    int              `json:"failed_auto_upgrade_count"`
	RecentUpgradeFailureCount int              `json:"recent_upgrade_failure_count"`
	// ExtendedSupportUpgradeFailureCount counts databases past standard support with a recent failed major upgrade.
	ExtendedSupportUpgradeFailureCount int `json:"extended_support_upgrade_failure_count"`
	// InferredAutoUpgradeFailureCount counts those whose failure was likely the AWS forced upgrade (inferred from timing).
	InferredAutoUpgradeFailureCount int             `json:"inferred_auto_upgrade_failure_count"`
	Findings                        []TargetFinding `json:"findings"`
	Warnings                        []string        `json:"warnings,omitempty"`
}

// IncompleteReasons lists why the report may be missing something: failed-upgrade events or upgrade
// targets that could not be fully read in some region, or databases whose lifecycle dates are unknown.
// Fallbacks that still produce a figure (built-in lifecycle calendar, baseline rates, minimum ACUs)
// are reported as warnings instead. It returns nil when nothing is missing.
func (r *Report) IncompleteReasons() []string {
	var reasons []string
	for _, cov := range r.RegionCoverage {
		if cov.Events != "" && cov.Events != "complete" {
			reasons = append(reasons, fmt.Sprintf("%s: events=%s", cov.Region, cov.Events))
		}
		if cov.EngineVersions != "" && cov.EngineVersions != "complete" {
			reasons = append(reasons, fmt.Sprintf("%s: engine_versions=%s", cov.Region, cov.EngineVersions))
		}
	}
	if r.UnknownLifecycleCount > 0 {
		reasons = append(reasons, fmt.Sprintf("%d database(s) with unknown lifecycle dates", r.UnknownLifecycleCount))
	}
	return reasons
}
