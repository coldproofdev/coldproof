package scan

import (
	"context"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch"
	cwtypes "github.com/aws/aws-sdk-go-v2/service/cloudwatch/types"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	rdstypes "github.com/aws/aws-sdk-go-v2/service/rds/types"

	"github.com/coldproofdev/coldproof/internal/pricing"
)

const (
	LifecycleExtendedEnabled  = "open-source-rds-extended-support"
	LifecycleExtendedDisabled = "open-source-rds-extended-support-disabled"
)

// RDSAPI is the minimal read-only surface needed by coldproof scan in one region.
type RDSAPI interface {
	DescribeDBMajorEngineVersions(ctx context.Context, params *rds.DescribeDBMajorEngineVersionsInput, optFns ...func(*rds.Options)) (*rds.DescribeDBMajorEngineVersionsOutput, error)
	DescribeDBEngineVersions(ctx context.Context, params *rds.DescribeDBEngineVersionsInput, optFns ...func(*rds.Options)) (*rds.DescribeDBEngineVersionsOutput, error)
	DescribeDBClusters(ctx context.Context, params *rds.DescribeDBClustersInput, optFns ...func(*rds.Options)) (*rds.DescribeDBClustersOutput, error)
	DescribeDBInstances(ctx context.Context, params *rds.DescribeDBInstancesInput, optFns ...func(*rds.Options)) (*rds.DescribeDBInstancesOutput, error)
	DescribeEvents(ctx context.Context, params *rds.DescribeEventsInput, optFns ...func(*rds.Options)) (*rds.DescribeEventsOutput, error)
}

// CloudWatchAPI fetches per-instance ServerlessDatabaseCapacity averages for Aurora Serverless v2.
type CloudWatchAPI interface {
	GetMetricStatistics(ctx context.Context, params *cloudwatch.GetMetricStatisticsInput, optFns ...func(*cloudwatch.Options)) (*cloudwatch.GetMetricStatisticsOutput, error)
}

// RateProvider resolves regional Extended Support hourly rates for an engine and major version.
type RateProvider interface {
	GetRatesForMajor(ctx context.Context, region, engine, majorVersion string) pricing.Rates
}

// RegionClients bundles read-only clients for a single AWS region.
type RegionClients struct {
	Region     string
	RDS        RDSAPI
	CloudWatch CloudWatchAPI
}

// Scanner audits RDS PostgreSQL and Aurora PostgreSQL Extended Support exposure and upgrade priority.
type Scanner struct {
	Rates RateProvider
	Now   func() time.Time
}

func NewScanner(rates RateProvider) *Scanner {
	return &Scanner{
		Rates: rates,
		Now:   func() time.Time { return time.Now().UTC() },
	}
}

func (s *Scanner) Scan(ctx context.Context, regions []RegionClients) (*Report, error) {
	now := s.Now().UTC()
	rep := &Report{
		GeneratedAt:    now,
		RegionsScanned: make([]string, 0, len(regions)),
		RegionCoverage: make([]RegionCoverage, 0, len(regions)),
	}

	seenRegions := make(map[string]bool, len(regions))
	for _, rc := range regions {
		normReg := strings.ToLower(strings.TrimSpace(rc.Region))
		if normReg == "" || seenRegions[normReg] {
			continue
		}
		seenRegions[normReg] = true
		rc.Region = normReg

		rep.RegionsScanned = append(rep.RegionsScanned, rc.Region)
		findings, cov, warnings, err := s.scanRegion(ctx, now, rc)
		if err != nil {
			return nil, fmt.Errorf("scan region %s: %w", rc.Region, err)
		}
		rep.RegionCoverage = append(rep.RegionCoverage, cov)
		rep.Warnings = append(rep.Warnings, warnings...)
		rep.Findings = append(rep.Findings, findings...)
	}

	rankAndSummarize(rep)
	return rep, nil
}

func (s *Scanner) scanRegion(ctx context.Context, now time.Time, rc RegionClients) ([]TargetFinding, RegionCoverage, []string, error) {
	var warnings []string

	lifecycles, lcCov, lcWarn, lcOmitted := fetchMajorLifecycles(ctx, rc.Region, rc.RDS)
	warnings = append(warnings, lcWarn...)

	upgradeTargets, evCov, evWarn := fetchExactUpgradeTargets(ctx, rc.Region, rc.RDS)
	warnings = append(warnings, evWarn...)

	failedUpgradeEvents, evtCov, evtWarn := fetchFailedUpgradeEvents(ctx, rc.Region, now, rc.RDS)
	warnings = append(warnings, evtWarn...)

	cov := RegionCoverage{
		Region:         rc.Region,
		Events:         evtCov,
		Lifecycles:     lcCov,
		EngineVersions: evCov,
	}

	clusters, err := listAllClusters(ctx, rc.RDS)
	if err != nil {
		return nil, cov, warnings, err
	}
	instances, err := listAllInstances(ctx, rc.RDS)
	if err != nil {
		return nil, cov, warnings, err
	}

	instancesByCluster := make(map[string][]rdstypes.DBInstance)
	var standaloneInstances []rdstypes.DBInstance
	for _, inst := range instances {
		eng := strings.ToLower(aws.ToString(inst.Engine))
		if eng != "postgres" && eng != "aurora-postgresql" {
			continue
		}
		if cid := aws.ToString(inst.DBClusterIdentifier); cid != "" {
			instancesByCluster[cid] = append(instancesByCluster[cid], inst)
		} else {
			standaloneInstances = append(standaloneInstances, inst)
		}
	}

	var findings []TargetFinding

	for _, inst := range standaloneInstances {
		f, w := s.evaluateStandaloneInstance(ctx, now, rc, inst, lifecycles, upgradeTargets, failedUpgradeEvents)
		warnings = append(warnings, w...)
		findings = append(findings, f)
	}

	for _, cl := range clusters {
		eng := strings.ToLower(aws.ToString(cl.Engine))
		if eng != "postgres" && eng != "aurora-postgresql" {
			continue
		}
		members := instancesByCluster[aws.ToString(cl.DBClusterIdentifier)]
		f, w := s.evaluateCluster(ctx, now, rc, cl, members, lifecycles, upgradeTargets, failedUpgradeEvents)
		warnings = append(warnings, w...)
		findings = append(findings, f)
	}

	// AWS returns no lifecycle dates for some major versions (a newly released one, for example).
	// That only matters, and is only reported, when a scanned database runs one of them.
	reported := make(map[string]bool)
	for _, f := range findings {
		key := f.Engine + ":" + f.MajorVersion
		if lcOmitted[key] && !reported[key] {
			reported[key] = true
			warnings = append(warnings, fmt.Sprintf("%s: DescribeDBMajorEngineVersions(%s %s) omitted lifecycle dates; preserved documented AWS release calendar fallback fields", rc.Region, f.Engine, f.MajorVersion))
			if cov.Lifecycles == "complete" {
				cov.Lifecycles = "partial_fallback"
			}
		}
	}

	return findings, cov, warnings, nil
}

func (s *Scanner) evaluateStandaloneInstance(
	ctx context.Context,
	now time.Time,
	rc RegionClients,
	inst rdstypes.DBInstance,
	lifecycles map[string]MajorLifecycle,
	upgradeTargets map[string][]string,
	failedEvents map[string]upgradeFailureEvent,
) (TargetFinding, []string) {
	var warnings []string
	id := aws.ToString(inst.DBInstanceIdentifier)
	eng := strings.ToLower(aws.ToString(inst.Engine))
	ver := aws.ToString(inst.EngineVersion)
	major := parseMajorVersion(ver)
	cls := aws.ToString(inst.DBInstanceClass)
	multiAZ := aws.ToBool(inst.MultiAZ)

	vcpusPerNode, _, err := pricing.VCPUsForInstanceClass(cls)
	if err != nil {
		warnings = append(warnings, fmt.Sprintf("%s/%s: %v (defaulting to 2 vCPUs for estimate)", rc.Region, id, err))
		vcpusPerNode = 2
	}
	nodeCount := 1
	if multiAZ {
		nodeCount = 2
	}
	totalVCPUs := vcpusPerNode * nodeCount

	rates := pricing.BaselineRates(rc.Region, eng)
	if s.Rates != nil {
		rates = s.Rates.GetRatesForMajor(ctx, rc.Region, eng, major)
	}
	warnings = append(warnings, rateWarnings(rc.Region, eng, major, false, rates)...)

	yr12Monthly := float64(totalVCPUs) * rates.Year1To2PerVCPUHr * pricing.HoursPerMonth
	yr3Monthly := float64(totalVCPUs) * rates.Year3PerVCPUHr * pricing.HoursPerMonth

	var pgNames []string
	customPG := false
	for _, pg := range inst.DBParameterGroups {
		name := aws.ToString(pg.DBParameterGroupName)
		if name != "" {
			pgNames = append(pgNames, name)
			if !strings.HasPrefix(name, "default.") {
				customPG = true
			}
		}
	}

	var pendingVer string
	if inst.PendingModifiedValues != nil && inst.PendingModifiedValues.EngineVersion != nil {
		pendingVer = aws.ToString(inst.PendingModifiedValues.EngineVersion)
	}

	lcSetting := normalizeLifecycleSupport(aws.ToString(inst.EngineLifecycleSupport))
	lc := lookupLifecycle(lifecycles, eng, major)
	failEv := failedEvents["instance:"+id]

	state, summary, activeMonthly, upcomingDelta, exposureCond := classifyStateAndCost(
		now, major, lcSetting, lc, pendingVer, failEv, yr12Monthly, yr3Monthly,
	)
	if state == StateLifecycleUnknown {
		warnings = append(warnings, fmt.Sprintf("%s/%s (%s %s): lifecycle dates unknown; excluded from active Extended Support totals (report totals marked incomplete)", rc.Region, id, eng, ver))
	}
	inferredOrigin := ""
	if state == StateExtendedUpgradeFailed {
		inferredOrigin = inferredFailureOrigin(failEv, lc)
	}
	targets, targetsKnown := lookupExactUpgradeTargets(upgradeTargets, eng, ver)

	return TargetFinding{
		Region:                             rc.Region,
		Identifier:                         id,
		ResourceKind:                       "rds-instance",
		Engine:                             eng,
		EngineVersion:                      ver,
		MajorVersion:                       major,
		InstanceClassSummary:               cls,
		MultiAZ:                            multiAZ,
		BilledNodeCount:                    nodeCount,
		TotalBilledVCPUs:                   totalVCPUs,
		EngineLifecycleSupport:             lcSetting,
		State:                              state,
		StateSummary:                       summary,
		StandardSupportEnd:                 lc.StandardSupportEndDate,
		DaysUntilStandardEOL:               computeDaysUntil(now, lc.StandardSupportEndDate),
		Year3SupportStart:                  lc.Year3StartDate,
		DaysUntilYear3:                     computeDaysUntil(now, lc.Year3StartDate),
		ActiveMonthlyUSD:                   roundCents(activeMonthly),
		ActiveAnnualUSD:                    roundCents(activeMonthly * 12),
		ProjectedYr12MonthlyUSD:            roundCents(yr12Monthly),
		ProjectedYr3MonthlyUSD:             roundCents(yr3Monthly),
		Upcoming90dDeltaMonthlyUSD:         roundCents(upcomingDelta),
		ExposureCondition:                  exposureCond,
		RateSource:                         rates.Source,
		RateProvenance:                     rates.Provenance,
		CustomParameterGroup:               customPG,
		ParameterGroupNames:                pgNames,
		ReadReplicaCount:                   len(inst.ReadReplicaDBInstanceIdentifiers) + len(inst.ReadReplicaDBClusterIdentifiers),
		PendingEngineVersion:               pendingVer,
		RecentFailedUpgradeEvt:             failEv.Message,
		RecentUpgradeFailureOrigin:         failEv.Origin,
		RecentUpgradeFailureOriginInferred: inferredOrigin,
		RecentFailedUpgradeAt:              failureDatePtr(failEv),
		TargetEligibilityKnown:             targetsKnown,
		ValidMajorTargets:                  targets,
		RehearsalSupported:                 true,
	}, warnings
}

func (s *Scanner) evaluateCluster(
	ctx context.Context,
	now time.Time,
	rc RegionClients,
	cl rdstypes.DBCluster,
	members []rdstypes.DBInstance,
	lifecycles map[string]MajorLifecycle,
	upgradeTargets map[string][]string,
	failedEvents map[string]upgradeFailureEvent,
) (TargetFinding, []string) {
	var warnings []string
	id := aws.ToString(cl.DBClusterIdentifier)
	eng := strings.ToLower(aws.ToString(cl.Engine))
	ver := aws.ToString(cl.EngineVersion)
	major := parseMajorVersion(ver)

	rates := pricing.BaselineRates(rc.Region, eng)
	if s.Rates != nil {
		rates = s.Rates.GetRatesForMajor(ctx, rc.Region, eng, major)
	}

	var totalVCPUs int
	var totalACUs float64
	var acuSources []string
	classCounts := make(map[string]int)

	var minACU float64
	if cl.ServerlessV2ScalingConfiguration != nil && cl.ServerlessV2ScalingConfiguration.MinCapacity != nil {
		minACU = aws.ToFloat64(cl.ServerlessV2ScalingConfiguration.MinCapacity)
	}

	for _, m := range members {
		cls := aws.ToString(m.DBInstanceClass)
		classCounts[cls]++
		vcpus, isServerless, err := pricing.VCPUsForInstanceClass(cls)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("%s/%s member %s: %v (defaulting to 2 vCPUs)", rc.Region, id, aws.ToString(m.DBInstanceIdentifier), err))
			vcpus = 2
		}
		if isServerless {
			instID := aws.ToString(m.DBInstanceIdentifier)
			acu, src, fallbackReason := fetchInstanceAverageACU(ctx, now, rc.CloudWatch, instID, minACU)
			totalACUs += acu
			acuSources = append(acuSources, src)
			if fallbackReason != "" {
				warnings = append(warnings, fmt.Sprintf("%s/%s member %s: CloudWatch ServerlessDatabaseCapacity unavailable (%s); Serverless v2 cost estimated from %.2f ACU (%s) instead of the 7-day average", rc.Region, id, instID, fallbackReason, acu, src))
			}
		} else {
			totalVCPUs += vcpus
		}
	}

	billedNodes := len(members)
	if eng == "postgres" && billedNodes == 0 && cl.DBClusterInstanceClass != nil {
		cls := aws.ToString(cl.DBClusterInstanceClass)
		classCounts[cls] = 3
		billedNodes = 3
		if v, _, err := pricing.VCPUsForInstanceClass(cls); err == nil {
			totalVCPUs = v * 3
		}
	}

	yr12Monthly := (float64(totalVCPUs)*rates.Year1To2PerVCPUHr + totalACUs*rates.Year1To2PerACUHr) * pricing.HoursPerMonth
	yr3Monthly := (float64(totalVCPUs)*rates.Year3PerVCPUHr + totalACUs*rates.Year3PerACUHr) * pricing.HoursPerMonth

	var pgNames []string
	customPG := false
	if cpg := aws.ToString(cl.DBClusterParameterGroup); cpg != "" {
		pgNames = append(pgNames, cpg)
		if !strings.HasPrefix(cpg, "default.") {
			customPG = true
		}
	}

	var pendingVer string
	if cl.PendingModifiedValues != nil && cl.PendingModifiedValues.EngineVersion != nil {
		pendingVer = aws.ToString(cl.PendingModifiedValues.EngineVersion)
	}

	lcSetting := normalizeLifecycleSupport(aws.ToString(cl.EngineLifecycleSupport))
	lc := lookupLifecycle(lifecycles, eng, major)
	failEv := failedEvents["cluster:"+id]
	if failEv.Message == "" {
		for _, m := range members {
			if ev := failedEvents["instance:"+aws.ToString(m.DBInstanceIdentifier)]; ev.Message != "" {
				failEv = ev
				break
			}
		}
	}

	warnings = append(warnings, rateWarnings(rc.Region, eng, major, totalACUs > 0, rates)...)

	state, summary, activeMonthly, upcomingDelta, exposureCond := classifyStateAndCost(
		now, major, lcSetting, lc, pendingVer, failEv, yr12Monthly, yr3Monthly,
	)
	if state == StateLifecycleUnknown {
		warnings = append(warnings, fmt.Sprintf("%s/%s (%s %s): lifecycle dates unknown; excluded from active Extended Support totals (report totals marked incomplete)", rc.Region, id, eng, ver))
	}
	inferredOrigin := ""
	if state == StateExtendedUpgradeFailed {
		inferredOrigin = inferredFailureOrigin(failEv, lc)
	}
	targets, targetsKnown := lookupExactUpgradeTargets(upgradeTargets, eng, ver)

	kind := "aurora-cluster"
	if eng == "postgres" {
		kind = "rds-multiaz-cluster"
	}

	var classSummaryParts []string
	for cls, cnt := range classCounts {
		classSummaryParts = append(classSummaryParts, fmt.Sprintf("%dx%s", cnt, cls))
	}
	sort.Strings(classSummaryParts)

	acuSource := ""
	if len(acuSources) > 0 {
		acuSource = acuSources[0]
	}

	return TargetFinding{
		Region:                             rc.Region,
		Identifier:                         id,
		ResourceKind:                       kind,
		Engine:                             eng,
		EngineVersion:                      ver,
		MajorVersion:                       major,
		InstanceClassSummary:               strings.Join(classSummaryParts, ","),
		MultiAZ:                            aws.ToBool(cl.MultiAZ) || billedNodes > 1,
		BilledNodeCount:                    billedNodes,
		TotalBilledVCPUs:                   totalVCPUs,
		TotalEstimatedACUs:                 roundCents(totalACUs),
		ACUSource:                          acuSource,
		EngineLifecycleSupport:             lcSetting,
		State:                              state,
		StateSummary:                       summary,
		StandardSupportEnd:                 lc.StandardSupportEndDate,
		DaysUntilStandardEOL:               computeDaysUntil(now, lc.StandardSupportEndDate),
		Year3SupportStart:                  lc.Year3StartDate,
		DaysUntilYear3:                     computeDaysUntil(now, lc.Year3StartDate),
		ActiveMonthlyUSD:                   roundCents(activeMonthly),
		ActiveAnnualUSD:                    roundCents(activeMonthly * 12),
		ProjectedYr12MonthlyUSD:            roundCents(yr12Monthly),
		ProjectedYr3MonthlyUSD:             roundCents(yr3Monthly),
		Upcoming90dDeltaMonthlyUSD:         roundCents(upcomingDelta),
		ExposureCondition:                  exposureCond,
		RateSource:                         rates.Source,
		RateProvenance:                     rates.Provenance,
		CustomParameterGroup:               customPG,
		ParameterGroupNames:                pgNames,
		ReadReplicaCount:                   len(cl.ReadReplicaIdentifiers),
		PendingEngineVersion:               pendingVer,
		RecentFailedUpgradeEvt:             failEv.Message,
		RecentUpgradeFailureOrigin:         failEv.Origin,
		RecentUpgradeFailureOriginInferred: inferredOrigin,
		RecentFailedUpgradeAt:              failureDatePtr(failEv),
		TargetEligibilityKnown:             targetsKnown,
		ValidMajorTargets:                  targets,
		RehearsalSupported:                 false,
	}, warnings
}

// eventLookback is how far back failed-upgrade events are read. RDS keeps events for 14 days.
const eventLookback = 14*24*time.Hour - time.Hour

type upgradeFailureEvent struct {
	Message string
	Origin  string // "automatic" | "manual" | "unknown", taken from the event text only
	Date    time.Time
}

// autoUpgradeInferenceWindow is how long after the end of standard support a failed upgrade
// of unknown origin is treated as likely started by AWS. AWS says the forced upgrade happens
// "on or shortly after" that date, and RDS event text does not say who started an upgrade.
const autoUpgradeInferenceWindow = 30 * 24 * time.Hour

// OriginInferredLikelyAutomatic marks a failure whose origin was inferred from timing.
const OriginInferredLikelyAutomatic = "likely_automatic"

// inferredFailureOrigin returns OriginInferredLikelyAutomatic when the event text does not
// state an origin and the failure happened within autoUpgradeInferenceWindow after standard
// support ended. It is a guess: a user's own failed attempt in that window looks the same.
func inferredFailureOrigin(ev upgradeFailureEvent, lc MajorLifecycle) string {
	if ev.Message == "" || ev.Origin != "unknown" || ev.Date.IsZero() || lc.StandardSupportEndDate == nil {
		return ""
	}
	eol := *lc.StandardSupportEndDate
	if ev.Date.Before(eol) || !ev.Date.Before(eol.Add(autoUpgradeInferenceWindow)) {
		return ""
	}
	return OriginInferredLikelyAutomatic
}

func failureDatePtr(ev upgradeFailureEvent) *time.Time {
	if ev.Message == "" || ev.Date.IsZero() {
		return nil
	}
	d := ev.Date.UTC()
	return &d
}

func rateWarnings(region, engine, major string, usesACU bool, rates pricing.Rates) []string {
	var out []string
	switch rates.Source {
	case pricing.SourceBaselineFallback:
		out = append(out, fmt.Sprintf("%s %s: using documented US baseline Extended Support fallback rates (regional AWS Price List rates were unavailable or --offline-rates was set)", region, engine))
	case "partial_price_list_api":
		out = append(out, fmt.Sprintf("%s %s: partial AWS Price List match; missing tiers fell back to documented US baseline rates", region, engine))
	}

	prov := rates.Provenance
	var proxies []string
	if prov.Year1To2VCPUMatch == pricing.MatchCrossMajorProxy && prov.Year1To2VCPUSKU != "" {
		proxies = append(proxies, prov.Year1To2VCPUSKU)
	}
	if prov.Year3VCPUMatch == pricing.MatchCrossMajorProxy && prov.Year3VCPUSKU != "" {
		proxies = append(proxies, prov.Year3VCPUSKU)
	}
	if usesACU {
		if prov.Year1To2ACUMatch == pricing.MatchCrossMajorProxy && prov.Year1To2ACUSKU != "" {
			proxies = append(proxies, prov.Year1To2ACUSKU)
		}
		if prov.Year3ACUMatch == pricing.MatchCrossMajorProxy && prov.Year3ACUSKU != "" {
			proxies = append(proxies, prov.Year3ACUSKU)
		}
	}
	if len(proxies) > 0 {
		out = append(out, fmt.Sprintf("%s %s %s: AWS Price List has no exact major-%s SKU for %s; used cross-major proxy SKU(s) (verify regional equivalence)", region, engine, major, major, strings.Join(proxies, ", ")))
	}
	return out
}

func formatYear3RateMultiplier(yr12Monthly, yr3Monthly float64) string {
	if yr12Monthly <= 0 || yr3Monthly <= 0 {
		return "Year 3 rate"
	}
	ratio := yr3Monthly / yr12Monthly
	if math.Abs(ratio-math.Round(ratio)) < 0.005 {
		return fmt.Sprintf("%.0fx rate", math.Round(ratio))
	}
	return fmt.Sprintf("%.2fx rate", ratio)
}

func isMajorUpgradePending(srcMajor, pendingVer string) bool {
	pMaj := parseMajorVersion(pendingVer)
	return srcMajor != "" && pMaj != "" && pMaj != srcMajor
}

func classifyStateAndCost(
	now time.Time,
	srcMajor string,
	lcSetting string,
	lc MajorLifecycle,
	pendingEngineVer string,
	failEv upgradeFailureEvent,
	yr12Monthly float64,
	yr3Monthly float64,
) (state LifecycleState, summary string, activeMonthly float64, upcoming90dDelta float64, exposureCondition string) {
	if lc.StandardSupportEndDate == nil {
		return StateLifecycleUnknown,
			"Lifecycle support dates unavailable (DescribeDBMajorEngineVersions unavailable/incomplete and major version absent from fallback calendar); Extended Support totals incomplete",
			0,
			0,
			"unknown_lifecycle"
	}

	inExtended := !now.Before(*lc.StandardSupportEndDate)
	inYear3 := lc.Year3StartDate != nil && !now.Before(*lc.Year3StartDate)
	daysUntilEOL := computeDaysUntil(now, lc.StandardSupportEndDate)
	daysUntilYr3 := computeDaysUntil(now, lc.Year3StartDate)
	yr3Mult := formatYear3RateMultiplier(yr12Monthly, yr3Monthly)
	pendingMajor := isMajorUpgradePending(srcMajor, pendingEngineVer)

	if inExtended && lcSetting != LifecycleExtendedDisabled {
		if inYear3 {
			activeMonthly = yr3Monthly
		} else {
			activeMonthly = yr12Monthly
			if lc.Year3StartDate != nil && daysUntilYr3 > 0 && daysUntilYr3 <= 90 {
				upcoming90dDelta = math.Max(0, yr3Monthly-activeMonthly)
			}
		}
	}

	// 1. Recent failed major upgrade past standard-support EOL while Extended Support is active.
	// Only classify as FAILED_AUTO_UPGRADE when the RDS event explicitly establishes automatic initiation;
	// report manual and unknown-origin failures separately under EXTENDED_SUPPORT_UPGRADE_FAILED.
	if inExtended && failEv.Message != "" && lcSetting != LifecycleExtendedDisabled {
		if failEv.Origin == "automatic" {
			return StateFailedAutoUpgrade,
				"Past standard-support EOL with failed automatic major upgrade rollback; Extended Support active and accruing charges until remediated",
				activeMonthly,
				upcoming90dDelta,
				"active"
		}
		originNote := "RDS event does not say who started it"
		if failEv.Origin == "manual" {
			originNote = "manual upgrade attempt"
		} else if inferredFailureOrigin(failEv, lc) != "" {
			originNote = "likely the AWS forced upgrade: it failed within 30 days after standard support ended; inferred from timing, not stated by RDS"
		}
		return StateExtendedUpgradeFailed,
			fmt.Sprintf("Past standard-support EOL with recent major upgrade failure (%s); Extended Support active and accruing charges", originNote),
			activeMonthly,
			upcoming90dDelta,
			"active"
	}

	// 2. Disabled Extended Support: projected figure is conditional exposure (only billed if auto-upgrade fails and AWS rolls back).
	// Ignore pending minor patches (e.g. 15.15 -> 15.16), and attribute pre-EOL queued major upgrades separately from forced AWS EOL auto-upgrades.
	if lcSetting == LifecycleExtendedDisabled {
		if inExtended || (lc.StandardSupportEndDate != nil && daysUntilEOL <= 14) {
			return StateDisabledUpgradePending,
				"Extended Support disabled at/past standard-support EOL; forced AWS auto-upgrade imminent/due (conditional surcharge applies if automatic upgrade fails and rolls back)",
				0,
				0,
				"conditional_if_auto_upgrade_fails"
		}
		if lc.StandardSupportEndDate != nil && daysUntilEOL <= 180 {
			msg := fmt.Sprintf("Extended Support disabled; AWS will forcibly auto-upgrade after standard support ends in %d days (conditional surcharge if auto-upgrade fails)", daysUntilEOL)
			if pendingMajor {
				msg += fmt.Sprintf(" (operator/maintenance major upgrade to %s currently queued)", pendingEngineVer)
			}
			return StateDisabledApproachingEOL, msg, 0, 0, "conditional_if_auto_upgrade_fails"
		}
		msg := fmt.Sprintf("Within standard support window (Extended Support disabled; standard support ends in %d days)", daysUntilEOL)
		if pendingMajor {
			msg = fmt.Sprintf("Within standard support window (queued major upgrade to %s pending maintenance window; Extended Support disabled)", pendingEngineVer)
		}
		return StateStandardSupport, msg, 0, 0, "conditional_if_auto_upgrade_fails"
	}

	// 3. Enabled Extended Support.
	if inExtended {
		tierLabel := "Years 1-2"
		if inYear3 {
			tierLabel = fmt.Sprintf("Year 3 (%s)", yr3Mult)
		} else if upcoming90dDelta > 0 {
			tierLabel = fmt.Sprintf("Years 1-2; Year 3 (%s) step-up +$%.2f/mo in %d days", yr3Mult, roundCents(upcoming90dDelta), daysUntilYr3)
		}
		return StateEnabledActiveSurcharge,
			fmt.Sprintf("Actively incurring Extended Support surcharges (%s)", tierLabel),
			activeMonthly,
			upcoming90dDelta,
			"active"
	}

	if lc.StandardSupportEndDate != nil && daysUntilEOL <= 90 {
		upcoming90dDelta = yr12Monthly
	}

	if lc.StandardSupportEndDate != nil && daysUntilEOL <= 180 {
		msg := fmt.Sprintf("Approaching Extended Support surcharge cliff in %d days", daysUntilEOL)
		if pendingMajor {
			msg += fmt.Sprintf(" (queued major upgrade to %s pending)", pendingEngineVer)
		}
		if failEv.Message != "" {
			msg += fmt.Sprintf(" (recent %s major upgrade attempt failed; still within standard support)", failEv.Origin)
		}
		return StateEnabledApproachingEOL, msg, 0, upcoming90dDelta, "projected_at_eol"
	}

	msg := "Within standard support window"
	if pendingMajor {
		msg += fmt.Sprintf(" (queued major upgrade to %s pending)", pendingEngineVer)
	}
	if failEv.Message != "" {
		msg += fmt.Sprintf(" (recent %s major upgrade attempt failed; still within standard support)", failEv.Origin)
	}
	return StateStandardSupport, msg, 0, 0, "projected_at_eol"
}

func rankAndSummarize(rep *Report) {
	if len(rep.Warnings) > 1 {
		seenWarn := make(map[string]bool, len(rep.Warnings))
		dedupWarn := make([]string, 0, len(rep.Warnings))
		for _, w := range rep.Warnings {
			if !seenWarn[w] {
				seenWarn[w] = true
				dedupWarn = append(dedupWarn, w)
			}
		}
		rep.Warnings = dedupWarn
	}

	for i := range rep.Findings {
		scoreDatabasePriority(&rep.Findings[i])
	}

	sort.SliceStable(rep.Findings, func(i, j int) bool {
		if rep.Findings[i].PriorityScore != rep.Findings[j].PriorityScore {
			return rep.Findings[i].PriorityScore > rep.Findings[j].PriorityScore
		}
		return rep.Findings[i].Identifier < rep.Findings[j].Identifier
	})

	rep.TotalTargets = len(rep.Findings)
	for i := range rep.Findings {
		f := &rep.Findings[i]
		f.PriorityRank = i + 1
		rep.ActiveMonthlyBurnUSD = roundCents(rep.ActiveMonthlyBurnUSD + f.ActiveMonthlyUSD)
		rep.ActiveAnnualBurnUSD = roundCents(rep.ActiveAnnualBurnUSD + f.ActiveAnnualUSD)
		rep.Upcoming90dMonthlyUSD = roundCents(rep.Upcoming90dMonthlyUSD + f.Upcoming90dDeltaMonthlyUSD)
		if f.State == StateLifecycleUnknown {
			rep.UnknownLifecycleCount++
			rep.IncompleteTotals = true
		}
		if f.State == StateDisabledApproachingEOL || f.State == StateDisabledUpgradePending {
			rep.ForcedUpgradeRiskCount++
		}
		if f.State == StateFailedAutoUpgrade {
			rep.FailedAutoUpgradeCount++
		}
		if f.State == StateFailedAutoUpgrade || f.State == StateExtendedUpgradeFailed {
			rep.ExtendedSupportUpgradeFailureCount++
		}
		if f.RecentUpgradeFailureOriginInferred == OriginInferredLikelyAutomatic {
			rep.InferredAutoUpgradeFailureCount++
		}
		if f.RecentFailedUpgradeEvt != "" {
			rep.RecentUpgradeFailureCount++
		}
	}
}

func scoreDatabasePriority(f *TargetFinding) {
	var score float64
	var reasons []string

	switch f.State {
	case StateFailedAutoUpgrade:
		score += 10000 + f.ActiveMonthlyUSD
		reasons = append(reasons, "past EOL with failed automatic major upgrade rollback (accruing Extended Support fees)")
	case StateExtendedUpgradeFailed:
		score += 9500 + f.ActiveMonthlyUSD
		origin := f.RecentUpgradeFailureOrigin
		if f.RecentUpgradeFailureOriginInferred == OriginInferredLikelyAutomatic {
			origin = "unknown, likely AWS forced upgrade (inferred from timing)"
		}
		reasons = append(reasons, fmt.Sprintf("past EOL with recent major upgrade failure (origin=%s; accruing Extended Support fees)", origin))
	case StateDisabledUpgradePending:
		score += 9000
		reasons = append(reasons, "imminent forced AWS auto-upgrade queued/due (Extended Support disabled)")
	case StateDisabledApproachingEOL:
		if f.DaysUntilStandardEOL <= 90 {
			score += 7500
			reasons = append(reasons, fmt.Sprintf("forced AWS auto-upgrade in %d days (Extended Support disabled)", f.DaysUntilStandardEOL))
		} else {
			score += 2000
			reasons = append(reasons, fmt.Sprintf("Extended Support disabled (%d days until forced upgrade)", f.DaysUntilStandardEOL))
		}
	case StateEnabledActiveSurcharge:
		score += 5000 + f.ActiveMonthlyUSD
		reasons = append(reasons, fmt.Sprintf("actively burning $%.2f/mo in Extended Support", f.ActiveMonthlyUSD))
		if f.Upcoming90dDeltaMonthlyUSD > 0 && f.DaysUntilYear3 > 0 && f.DaysUntilYear3 <= 90 {
			yr3Mult := formatYear3RateMultiplier(f.ProjectedYr12MonthlyUSD, f.ProjectedYr3MonthlyUSD)
			score += 800 + f.Upcoming90dDeltaMonthlyUSD
			reasons = append(reasons, fmt.Sprintf("Year 3 (%s) step-up of +$%.2f/mo starts in %d days", yr3Mult, f.Upcoming90dDeltaMonthlyUSD, f.DaysUntilYear3))
		}
	case StateEnabledApproachingEOL:
		urgencyBonus := math.Max(0, float64(180-f.DaysUntilStandardEOL)*15)
		score += 2500 + urgencyBonus + f.ProjectedYr12MonthlyUSD
		reasons = append(reasons, fmt.Sprintf("surcharge of $%.2f/mo starts in %d days", f.ProjectedYr12MonthlyUSD, f.DaysUntilStandardEOL))
	case StateLifecycleUnknown:
		score += 2200 + f.ProjectedYr12MonthlyUSD
		reasons = append(reasons, "lifecycle support dates unknown; manual version verification required")
	default:
		score += math.Max(0, 100-float64(f.DaysUntilStandardEOL)/10)
		reasons = append(reasons, "currently in standard support")
	}

	if isMajorUpgradePending(f.MajorVersion, f.PendingEngineVersion) && f.State != StateDisabledUpgradePending {
		score += 300
		reasons = append(reasons, fmt.Sprintf("queued major upgrade to %s pending maintenance window", f.PendingEngineVersion))
	}

	if f.RecentFailedUpgradeEvt != "" && f.State != StateFailedAutoUpgrade && f.State != StateExtendedUpgradeFailed {
		score += 500
		reasons = append(reasons, fmt.Sprintf("recent %s upgrade attempt failed during standard support", f.RecentUpgradeFailureOrigin))
	}
	if f.CustomParameterGroup {
		score += 150
		reasons = append(reasons, "custom parameter group requires version mapping & rehearsal")
	}
	if f.ReadReplicaCount > 0 {
		score += 100
		reasons = append(reasons, fmt.Sprintf("%d read replica(s) impact cutover window", f.ReadReplicaCount))
	}

	switch {
	case f.State == StateFailedAutoUpgrade || f.State == StateExtendedUpgradeFailed ||
		f.State == StateDisabledUpgradePending ||
		(f.State == StateDisabledApproachingEOL && f.DaysUntilStandardEOL <= 90):
		f.PriorityTier = PriorityP0Critical
	case f.State == StateEnabledActiveSurcharge ||
		(f.State == StateEnabledApproachingEOL && f.DaysUntilStandardEOL <= 90):
		f.PriorityTier = PriorityP1High
	case f.State == StateEnabledApproachingEOL || f.State == StateDisabledApproachingEOL || f.State == StateLifecycleUnknown:
		f.PriorityTier = PriorityP2Medium
	default:
		f.PriorityTier = PriorityP3Low
	}

	f.PriorityScore = roundCents(score)
	f.PriorityReasons = reasons
}

// fetchMajorLifecycles returns lifecycle dates per "engine:major", the coverage status, warnings, and
// the set of keys for which AWS answered but omitted dates, so built-in calendar dates were kept.
func fetchMajorLifecycles(ctx context.Context, region string, client RDSAPI) (map[string]MajorLifecycle, string, []string, map[string]bool) {
	result := defaultPostgresLifecycles()
	var warnings []string
	omitted := make(map[string]bool)

	engines := []string{"postgres", "aurora-postgresql"}
	failedFirstPage := 0
	partialFallback := false

	for _, eng := range engines {
		var marker *string
		page := 0
		for {
			out, err := client.DescribeDBMajorEngineVersions(ctx, &rds.DescribeDBMajorEngineVersionsInput{
				Engine: aws.String(eng),
				Marker: marker,
			})
			if err != nil {
				if page == 0 {
					failedFirstPage++
					warnings = append(warnings, fmt.Sprintf("%s: DescribeDBMajorEngineVersions(%s) failed (%v); using documented AWS release calendar fallback", region, eng, err))
				} else {
					partialFallback = true
					warnings = append(warnings, fmt.Sprintf("%s: DescribeDBMajorEngineVersions(%s) pagination interrupted after %d page(s) (%v); remaining versions use documented AWS release calendar fallback", region, eng, page, err))
				}
				break
			}
			page++
			for _, mv := range out.DBMajorEngineVersions {
				maj := aws.ToString(mv.MajorEngineVersion)
				if maj == "" {
					continue
				}
				key := eng + ":" + maj
				entry, hadFallback := result[key]
				if !hadFallback {
					entry = MajorLifecycle{
						Engine:       eng,
						MajorVersion: maj,
					}
				}
				sawStd := false
				sawExtStart := false
				for _, lc := range mv.SupportedEngineLifecycles {
					switch string(lc.LifecycleSupportName) {
					case "open-source-rds-standard-support":
						if lc.LifecycleSupportEndDate != nil {
							t := lc.LifecycleSupportEndDate.UTC()
							entry.StandardSupportEndDate = &t
							sawStd = true
						}
					case "open-source-rds-extended-support":
						if lc.LifecycleSupportStartDate != nil {
							t := lc.LifecycleSupportStartDate.UTC()
							entry.ExtendedSupportStartDate = &t
							yr3 := t.AddDate(2, 0, 0)
							entry.Year3StartDate = &yr3
							sawExtStart = true
						}
						if lc.LifecycleSupportEndDate != nil {
							t := lc.LifecycleSupportEndDate.UTC()
							entry.ExtendedSupportEndDate = &t
						}
					}
				}
				if entry.StandardSupportEndDate != nil && entry.Year3StartDate == nil {
					extStart := entry.StandardSupportEndDate.Add(time.Second).UTC()
					entry.ExtendedSupportStartDate = &extStart
					yr3 := extStart.AddDate(2, 0, 0)
					entry.Year3StartDate = &yr3
				}
				if (!sawStd || !sawExtStart) && hadFallback {
					omitted[key] = true
				}
				result[key] = entry
			}
			if out.Marker == nil || *out.Marker == "" {
				break
			}
			marker = out.Marker
		}
	}

	covStatus := "complete"
	if failedFirstPage == len(engines) {
		covStatus = "fallback"
	} else if failedFirstPage > 0 || partialFallback {
		covStatus = "partial_fallback"
	}
	return result, covStatus, warnings, omitted
}

func defaultPostgresLifecycles() map[string]MajorLifecycle {
	mk := func(eng, maj, stdEnd, extStart, yr3Start, extEnd string) MajorLifecycle {
		parse := func(s string) *time.Time {
			t, _ := time.Parse(time.RFC3339, s)
			return &t
		}
		return MajorLifecycle{
			Engine:                   eng,
			MajorVersion:             maj,
			StandardSupportEndDate:   parse(stdEnd),
			ExtendedSupportStartDate: parse(extStart),
			Year3StartDate:           parse(yr3Start),
			ExtendedSupportEndDate:   parse(extEnd),
		}
	}

	m := make(map[string]MajorLifecycle)
	for _, eng := range []string{"postgres", "aurora-postgresql"} {
		m[eng+":11"] = mk(eng, "11", "2024-02-29T23:59:59Z", "2024-04-01T00:00:00Z", "2026-04-01T00:00:00Z", "2027-03-31T23:59:59Z")
		m[eng+":12"] = mk(eng, "12", "2025-02-28T23:59:59Z", "2025-03-01T00:00:00Z", "2027-03-01T00:00:00Z", "2028-02-29T23:59:59Z")
		m[eng+":13"] = mk(eng, "13", "2026-02-28T23:59:59Z", "2026-03-01T00:00:00Z", "2028-03-01T00:00:00Z", "2029-02-28T23:59:59Z")
		m[eng+":14"] = mk(eng, "14", "2027-02-28T23:59:59Z", "2027-03-01T00:00:00Z", "2029-03-01T00:00:00Z", "2030-02-28T23:59:59Z")
		m[eng+":15"] = mk(eng, "15", "2028-02-29T23:59:59Z", "2028-03-01T00:00:00Z", "2030-03-01T00:00:00Z", "2031-02-28T23:59:59Z")
		m[eng+":16"] = mk(eng, "16", "2029-02-28T23:59:59Z", "2029-03-01T00:00:00Z", "2031-03-01T00:00:00Z", "2032-02-29T23:59:59Z")
		m[eng+":17"] = mk(eng, "17", "2030-02-28T23:59:59Z", "2030-03-01T00:00:00Z", "2032-03-01T00:00:00Z", "2033-02-28T23:59:59Z")
		m[eng+":18"] = mk(eng, "18", "2031-02-28T23:59:59Z", "2031-03-01T00:00:00Z", "2033-03-01T00:00:00Z", "2034-02-28T23:59:59Z")
	}
	return m
}

// fetchExactUpgradeTargets preserves exact source minor-version eligibility and selects
// the highest numeric minor target per major version (never falling back across minors).
func fetchExactUpgradeTargets(ctx context.Context, region string, client RDSAPI) (map[string][]string, string, []string) {
	exactSets := make(map[string]map[string]bool)
	var warnings []string
	engines := []string{"postgres", "aurora-postgresql"}
	failedFirstPage := 0
	partialFailure := false

	for _, eng := range engines {
		var marker *string
		page := 0
		for {
			out, err := client.DescribeDBEngineVersions(ctx, &rds.DescribeDBEngineVersionsInput{
				Engine: aws.String(eng),
				Marker: marker,
			})
			if err != nil {
				if page == 0 {
					failedFirstPage++
					warnings = append(warnings, fmt.Sprintf("%s: DescribeDBEngineVersions(%s) failed (%v); valid upgrade target metadata unavailable", region, eng, err))
				} else {
					partialFailure = true
					warnings = append(warnings, fmt.Sprintf("%s: DescribeDBEngineVersions(%s) pagination interrupted after %d page(s) (%v); valid upgrade target metadata is partial", region, eng, page, err))
				}
				break
			}
			page++
			for _, ev := range out.DBEngineVersions {
				exactVer := aws.ToString(ev.EngineVersion)
				if exactVer == "" {
					continue
				}
				srcMajor := parseMajorVersion(exactVer)
				exactKey := eng + ":" + exactVer
				if exactSets[exactKey] == nil {
					exactSets[exactKey] = make(map[string]bool)
				}
				for _, ut := range ev.ValidUpgradeTarget {
					if aws.ToBool(ut.IsMajorVersionUpgrade) {
						dstVer := aws.ToString(ut.EngineVersion)
						dstMajor := parseMajorVersion(dstVer)
						if dstMajor != "" && dstMajor != srcMajor {
							exactSets[exactKey][dstVer] = true
						}
					}
				}
			}
			if out.Marker == nil || *out.Marker == "" {
				break
			}
			marker = out.Marker
		}
	}

	outMap := make(map[string][]string, len(exactSets))
	for k, set := range exactSets {
		latestPerMajor := make(map[string]string)
		for v := range set {
			maj := parseMajorVersion(v)
			cur, exists := latestPerMajor[maj]
			if !exists || CompareEngineVersions(v, cur) > 0 {
				latestPerMajor[maj] = v
			}
		}
		dedup := make([]string, 0, len(latestPerMajor))
		for _, v := range latestPerMajor {
			dedup = append(dedup, v)
		}
		sort.Slice(dedup, func(i, j int) bool {
			return CompareEngineVersions(dedup[i], dedup[j]) < 0
		})
		outMap[k] = dedup
	}

	covStatus := "complete"
	if failedFirstPage == len(engines) {
		covStatus = "missing"
	} else if failedFirstPage > 0 || partialFailure {
		covStatus = "partial"
	}
	return outMap, covStatus, warnings
}

func lookupExactUpgradeTargets(m map[string][]string, engine, exactVer string) ([]string, bool) {
	list, known := m[engine+":"+exactVer]
	return list, known
}

// CompareEngineVersions compares dot-separated numeric version strings (e.g. "17.12" > "17.9").
func CompareEngineVersions(a, b string) int {
	pa := strings.Split(strings.TrimSpace(a), ".")
	pb := strings.Split(strings.TrimSpace(b), ".")
	maxLen := len(pa)
	if len(pb) > maxLen {
		maxLen = len(pb)
	}
	for i := 0; i < maxLen; i++ {
		var sa, sb string
		if i < len(pa) {
			sa = pa[i]
		}
		if i < len(pb) {
			sb = pb[i]
		}
		na, errA := strconv.Atoi(leadDigits(sa))
		nb, errB := strconv.Atoi(leadDigits(sb))
		switch {
		case errA == nil && errB == nil:
			if na != nb {
				if na < nb {
					return -1
				}
				return 1
			}
		default:
			if sa != sb {
				return strings.Compare(sa, sb)
			}
		}
	}
	return 0
}

func leadDigits(s string) string {
	var i int
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return s[:i]
}

var (
	reEvtUpgradeWord   = regexp.MustCompile(`(?i)\b(pg_upgrade|upgrades?|upgraded|upgrading)\b`)
	reEvtMinorWord     = regexp.MustCompile(`(?i)\bminor\b`)
	reEvtMajorWord     = regexp.MustCompile(`(?i)\b(major|pg_upgrade)\b`)
	reEvtManualWord    = regexp.MustCompile(`(?i)\b(manual|manually|user-initiated|user\s+initiated)\b`)
	reEvtAutomaticWord = regexp.MustCompile(`(?i)\b(automatic|automatically|auto-upgrade|auto\s+upgrade)\b`)
	reEvtFailureTokens = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\b(cannot|can\s+not|can't|couldn't|could\s+not)\s+(be\s+)?(upgraded?|completed)\b`),
		regexp.MustCompile(`(?i)\bunable\s+to\s+upgrade\b`),
		regexp.MustCompile(`(?i)\b(failed|failure|aborted|blocked)\b`),
		regexp.MustCompile(`(?i)\b(rolled\s+back|rollback)\b`),
		regexp.MustCompile(`(?i)\b[1-9][0-9]*\s+errors?\b`),
		regexp.MustCompile(`(?i)\b(upgrade|precheck|pre-check)\s+errors?\b`),
		regexp.MustCompile(`(?i)\berrors?\s+(during|upgrading|in\s+upgrade)\b`),
	}
)

// classifyUpgradeFailureEvent separates upgrade type (ignoring minor upgrades), failure/rollback
// outcome (handling "10 errors" vs "0 errors"/"no errors" and "failed and rollback completed successfully"),
// and initiation origin ("automatic" | "manual" | "unknown").
func classifyUpgradeFailureEvent(msg string) (bool, string) {
	trimmed := strings.TrimSpace(msg)
	if !reEvtUpgradeWord.MatchString(trimmed) {
		return false, ""
	}
	if reEvtMinorWord.MatchString(trimmed) && !reEvtMajorWord.MatchString(trimmed) {
		return false, ""
	}

	matchedFailure := false
	for _, rx := range reEvtFailureTokens {
		if rx.MatchString(trimmed) {
			matchedFailure = true
			break
		}
	}
	if !matchedFailure {
		return false, ""
	}

	switch {
	case reEvtManualWord.MatchString(trimmed):
		return true, "manual"
	case reEvtAutomaticWord.MatchString(trimmed):
		return true, "automatic"
	default:
		return true, "unknown"
	}
}

func isUpgradeFailureMessage(msg string) bool {
	ok, _ := classifyUpgradeFailureEvent(msg)
	return ok
}

func fetchFailedUpgradeEvents(ctx context.Context, region string, now time.Time, client RDSAPI) (map[string]upgradeFailureEvent, string, []string) {
	events := make(map[string]upgradeFailureEvent)
	var warnings []string
	// RDS rejects a StartTime more than 14 days old, and the request arrives after "now" was taken,
	// so asking for exactly 14 days always fails. Stay an hour inside the limit.
	start := now.Add(-eventLookback)
	var marker *string
	page := 0
	for {
		out, err := client.DescribeEvents(ctx, &rds.DescribeEventsInput{
			StartTime: &start,
			Marker:    marker,
		})
		if err != nil {
			if page == 0 {
				warnings = append(warnings, fmt.Sprintf("%s: rds:DescribeEvents failed (%v); recent failed-upgrade event coverage is missing (rollback and failure counts may be understated)", region, err))
				return events, "missing", warnings
			}
			warnings = append(warnings, fmt.Sprintf("%s: rds:DescribeEvents pagination interrupted after %d page(s) (%v); recent failed-upgrade event coverage is partial (rollback and failure counts may be understated)", region, page, err))
			return events, "partial", warnings
		}
		page++
		for _, ev := range out.Events {
			msg := aws.ToString(ev.Message)
			ok, origin := classifyUpgradeFailureEvent(msg)
			if !ok {
				continue
			}
			srcID := aws.ToString(ev.SourceIdentifier)
			if srcID == "" {
				continue
			}
			rec := upgradeFailureEvent{Message: msg, Origin: origin}
			if ev.Date != nil {
				rec.Date = *ev.Date
			}
			key := "instance:" + srcID
			if ev.SourceType == rdstypes.SourceTypeDbCluster {
				key = "cluster:" + srcID
			}
			// Keep the most recent failure for each source.
			if prev, seen := events[key]; !seen || !rec.Date.Before(prev.Date) {
				events[key] = rec
			}
		}
		if out.Marker == nil || *out.Marker == "" {
			break
		}
		marker = out.Marker
	}
	return events, "complete", warnings
}

// fetchInstanceAverageACU returns the 7-day average ACUs for one Serverless v2 instance. When CloudWatch
// cannot supply it, the third return value says why and the estimate falls back to the cluster minimum.
func fetchInstanceAverageACU(ctx context.Context, now time.Time, cw CloudWatchAPI, instanceID string, fallbackMinACU float64) (float64, string, string) {
	reason := "no CloudWatch client"
	if cw != nil && instanceID != "" {
		start := now.Add(-7 * 24 * time.Hour)
		out, err := cw.GetMetricStatistics(ctx, &cloudwatch.GetMetricStatisticsInput{
			Namespace:  aws.String("AWS/RDS"),
			MetricName: aws.String("ServerlessDatabaseCapacity"),
			Dimensions: []cwtypes.Dimension{
				{
					Name:  aws.String("DBInstanceIdentifier"),
					Value: aws.String(instanceID),
				},
			},
			StartTime:  &start,
			EndTime:    &now,
			Period:     aws.Int32(3600),
			Statistics: []cwtypes.Statistic{cwtypes.StatisticAverage},
		})
		switch {
		case err != nil:
			reason = fmt.Sprintf("cloudwatch:GetMetricStatistics failed: %v", err)
		case len(out.Datapoints) == 0:
			reason = "no datapoints in the last 7 days"
		default:
			reason = "no datapoints in the last 7 days"
			var sum float64
			var count int
			for _, dp := range out.Datapoints {
				if dp.Average != nil {
					sum += *dp.Average
					count++
				}
			}
			if count > 0 {
				return sum / float64(count), "cloudwatch_7d_instance_avg", ""
			}
		}
	}
	if fallbackMinACU > 0 {
		return fallbackMinACU, "cluster_min_acu_fallback", reason
	}
	return 0.5, "default_0.5_acu_fallback", reason
}

func listAllClusters(ctx context.Context, client RDSAPI) ([]rdstypes.DBCluster, error) {
	var all []rdstypes.DBCluster
	var marker *string
	for {
		out, err := client.DescribeDBClusters(ctx, &rds.DescribeDBClustersInput{Marker: marker})
		if err != nil {
			return nil, err
		}
		all = append(all, out.DBClusters...)
		if out.Marker == nil || *out.Marker == "" {
			break
		}
		marker = out.Marker
	}
	return all, nil
}

func listAllInstances(ctx context.Context, client RDSAPI) ([]rdstypes.DBInstance, error) {
	var all []rdstypes.DBInstance
	var marker *string
	for {
		out, err := client.DescribeDBInstances(ctx, &rds.DescribeDBInstancesInput{Marker: marker})
		if err != nil {
			return nil, err
		}
		all = append(all, out.DBInstances...)
		if out.Marker == nil || *out.Marker == "" {
			break
		}
		marker = out.Marker
	}
	return all, nil
}

func normalizeLifecycleSupport(val string) string {
	v := strings.TrimSpace(strings.ToLower(val))
	if v == "" {
		return LifecycleExtendedEnabled
	}
	return v
}

func lookupLifecycle(m map[string]MajorLifecycle, engine, major string) MajorLifecycle {
	if lc, ok := m[engine+":"+major]; ok {
		return lc
	}
	return MajorLifecycle{Engine: engine, MajorVersion: major}
}

func parseMajorVersion(ver string) string {
	v := strings.TrimSpace(ver)
	if v == "" {
		return ""
	}
	parts := strings.Split(v, ".")
	return parts[0]
}

func computeDaysUntil(now time.Time, target *time.Time) int {
	if target == nil {
		return 0
	}
	diff := target.Sub(now)
	return int(math.Ceil(diff.Hours() / 24.0))
}

func roundCents(v float64) float64 {
	return math.Round(v*100) / 100
}
