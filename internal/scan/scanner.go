package scan

import (
	"context"
	"fmt"
	"math"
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
	}

	for _, rc := range regions {
		rep.RegionsScanned = append(rep.RegionsScanned, rc.Region)
		findings, warnings, err := s.scanRegion(ctx, now, rc)
		if err != nil {
			return nil, fmt.Errorf("scan region %s: %w", rc.Region, err)
		}
		rep.Warnings = append(rep.Warnings, warnings...)
		rep.Findings = append(rep.Findings, findings...)
	}

	rankAndSummarize(rep)
	return rep, nil
}

func (s *Scanner) scanRegion(ctx context.Context, now time.Time, rc RegionClients) ([]TargetFinding, []string, error) {
	var warnings []string

	lifecycles, lcWarn := fetchMajorLifecycles(ctx, rc.RDS)
	warnings = append(warnings, lcWarn...)

	upgradeTargets := fetchExactUpgradeTargets(ctx, rc.RDS)
	failedUpgradeEvents := fetchFailedUpgradeEvents(ctx, now, rc.RDS)

	clusters, err := listAllClusters(ctx, rc.RDS)
	if err != nil {
		return nil, warnings, err
	}
	instances, err := listAllInstances(ctx, rc.RDS)
	if err != nil {
		return nil, warnings, err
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

	return findings, warnings, nil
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
	if pw := proxyRateWarning(rc.Region, eng, major, false, rates.Provenance); pw != "" {
		warnings = append(warnings, pw)
	}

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
		now, lcSetting, lc, pendingVer, failEv, yr12Monthly, yr3Monthly,
	)
	targets, targetsKnown := lookupExactUpgradeTargets(upgradeTargets, eng, ver)

	return TargetFinding{
		Region:                     rc.Region,
		Identifier:                 id,
		ResourceKind:               "rds-instance",
		Engine:                     eng,
		EngineVersion:              ver,
		MajorVersion:               major,
		InstanceClassSummary:       cls,
		MultiAZ:                    multiAZ,
		BilledNodeCount:            nodeCount,
		TotalBilledVCPUs:           totalVCPUs,
		EngineLifecycleSupport:     lcSetting,
		State:                      state,
		StateSummary:               summary,
		StandardSupportEnd:         lc.StandardSupportEndDate,
		DaysUntilStandardEOL:       computeDaysUntil(now, lc.StandardSupportEndDate),
		Year3SupportStart:          lc.Year3StartDate,
		DaysUntilYear3:             computeDaysUntil(now, lc.Year3StartDate),
		ActiveMonthlyUSD:           roundCents(activeMonthly),
		ActiveAnnualUSD:            roundCents(activeMonthly * 12),
		ProjectedYr12MonthlyUSD:    roundCents(yr12Monthly),
		ProjectedYr3MonthlyUSD:     roundCents(yr3Monthly),
		Upcoming90dDeltaMonthlyUSD: roundCents(upcomingDelta),
		ExposureCondition:          exposureCond,
		RateSource:                 rates.Source,
		RateProvenance:             rates.Provenance,
		CustomParameterGroup:       customPG,
		ParameterGroupNames:        pgNames,
		ReadReplicaCount:           len(inst.ReadReplicaDBInstanceIdentifiers) + len(inst.ReadReplicaDBClusterIdentifiers),
		PendingEngineVersion:       pendingVer,
		RecentFailedUpgradeEvt:     failEv.Message,
		RecentUpgradeFailureOrigin: failEv.Origin,
		TargetEligibilityKnown:     targetsKnown,
		ValidMajorTargets:          targets,
		RehearsalSupported:         true,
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
			acu, src := fetchInstanceAverageACU(ctx, now, rc.CloudWatch, instID, minACU)
			totalACUs += acu
			acuSources = append(acuSources, src)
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

	if pw := proxyRateWarning(rc.Region, eng, major, totalACUs > 0, rates.Provenance); pw != "" {
		warnings = append(warnings, pw)
	}

	state, summary, activeMonthly, upcomingDelta, exposureCond := classifyStateAndCost(
		now, lcSetting, lc, pendingVer, failEv, yr12Monthly, yr3Monthly,
	)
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
		Region:                     rc.Region,
		Identifier:                 id,
		ResourceKind:               kind,
		Engine:                     eng,
		EngineVersion:              ver,
		MajorVersion:               major,
		InstanceClassSummary:       strings.Join(classSummaryParts, ","),
		MultiAZ:                    aws.ToBool(cl.MultiAZ) || billedNodes > 1,
		BilledNodeCount:            billedNodes,
		TotalBilledVCPUs:           totalVCPUs,
		TotalEstimatedACUs:         roundCents(totalACUs),
		ACUSource:                  acuSource,
		EngineLifecycleSupport:     lcSetting,
		State:                      state,
		StateSummary:               summary,
		StandardSupportEnd:         lc.StandardSupportEndDate,
		DaysUntilStandardEOL:       computeDaysUntil(now, lc.StandardSupportEndDate),
		Year3SupportStart:          lc.Year3StartDate,
		DaysUntilYear3:             computeDaysUntil(now, lc.Year3StartDate),
		ActiveMonthlyUSD:           roundCents(activeMonthly),
		ActiveAnnualUSD:            roundCents(activeMonthly * 12),
		ProjectedYr12MonthlyUSD:    roundCents(yr12Monthly),
		ProjectedYr3MonthlyUSD:     roundCents(yr3Monthly),
		Upcoming90dDeltaMonthlyUSD: roundCents(upcomingDelta),
		ExposureCondition:          exposureCond,
		RateSource:                 rates.Source,
		RateProvenance:             rates.Provenance,
		CustomParameterGroup:       customPG,
		ParameterGroupNames:        pgNames,
		ReadReplicaCount:           len(cl.ReadReplicaIdentifiers),
		PendingEngineVersion:       pendingVer,
		RecentFailedUpgradeEvt:     failEv.Message,
		RecentUpgradeFailureOrigin: failEv.Origin,
		TargetEligibilityKnown:     targetsKnown,
		ValidMajorTargets:          targets,
		RehearsalSupported:         false,
	}, warnings
}

type upgradeFailureEvent struct {
	Message string
	Origin  string // "automatic" | "manual" | "unknown"
}

func proxyRateWarning(region, engine, major string, usesACU bool, prov pricing.RateProvenance) string {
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
	if len(proxies) == 0 {
		return ""
	}
	return fmt.Sprintf("%s %s %s: AWS Price List has no exact major-%s SKU for %s; used cross-major proxy SKU(s) (verify regional equivalence)", region, engine, major, major, strings.Join(proxies, ", "))
}

func classifyStateAndCost(
	now time.Time,
	lcSetting string,
	lc MajorLifecycle,
	pendingEngineVer string,
	failEv upgradeFailureEvent,
	yr12Monthly float64,
	yr3Monthly float64,
) (state LifecycleState, summary string, activeMonthly float64, upcoming90dDelta float64, exposureCondition string) {
	inExtended := lc.StandardSupportEndDate != nil && !now.Before(*lc.StandardSupportEndDate)
	inYear3 := lc.Year3StartDate != nil && !now.Before(*lc.Year3StartDate)
	daysUntilEOL := computeDaysUntil(now, lc.StandardSupportEndDate)
	daysUntilYr3 := computeDaysUntil(now, lc.Year3StartDate)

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
		originNote := "initiation origin unknown from RDS event"
		if failEv.Origin == "manual" {
			originNote = "manual upgrade attempt"
		}
		return StateExtendedUpgradeFailed,
			fmt.Sprintf("Past standard-support EOL with recent major upgrade failure (%s); Extended Support active and accruing charges", originNote),
			activeMonthly,
			upcoming90dDelta,
			"active"
	}

	// 2. Disabled Extended Support: projected figure is conditional exposure (only billed if auto-upgrade fails and AWS rolls back).
	if lcSetting == LifecycleExtendedDisabled {
		if pendingEngineVer != "" || inExtended || (lc.StandardSupportEndDate != nil && daysUntilEOL <= 14) {
			return StateDisabledUpgradePending,
				"Extended Support disabled with major upgrade pending/imminent; conditional surcharge applies only if automatic upgrade fails and rolls back",
				0,
				0,
				"conditional_if_auto_upgrade_fails"
		}
		return StateDisabledApproachingEOL,
			fmt.Sprintf("Extended Support disabled; AWS will forcibly auto-upgrade after standard support ends in %d days (conditional surcharge if auto-upgrade fails)", daysUntilEOL),
			0,
			0,
			"conditional_if_auto_upgrade_fails"
	}

	// 3. Enabled Extended Support.
	if inExtended {
		tierLabel := "Years 1-2"
		if inYear3 {
			tierLabel = "Year 3 (2x rate)"
		} else if upcoming90dDelta > 0 {
			tierLabel = fmt.Sprintf("Years 1-2; Year 3 2x step-up +$%.2f/mo in %d days", roundCents(upcoming90dDelta), daysUntilYr3)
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
		if failEv.Message != "" {
			msg += fmt.Sprintf(" (recent %s upgrade attempt failed; still within standard support)", failEv.Origin)
		}
		return StateEnabledApproachingEOL, msg, 0, upcoming90dDelta, "projected_at_eol"
	}

	msg := "Within standard support window"
	if failEv.Message != "" {
		msg += fmt.Sprintf(" (recent %s upgrade attempt failed; still within standard support)", failEv.Origin)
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
		if f.State == StateDisabledApproachingEOL || f.State == StateDisabledUpgradePending {
			rep.ForcedUpgradeRiskCount++
		}
		if f.State == StateFailedAutoUpgrade {
			rep.FailedAutoUpgradeCount++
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
		reasons = append(reasons, fmt.Sprintf("past EOL with recent major upgrade failure (origin=%s; accruing Extended Support fees)", f.RecentUpgradeFailureOrigin))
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
			score += 800 + f.Upcoming90dDeltaMonthlyUSD
			reasons = append(reasons, fmt.Sprintf("Year 3 (2x rate) step-up of +$%.2f/mo starts in %d days", f.Upcoming90dDeltaMonthlyUSD, f.DaysUntilYear3))
		}
	case StateEnabledApproachingEOL:
		urgencyBonus := math.Max(0, float64(180-f.DaysUntilStandardEOL)*15)
		score += 2500 + urgencyBonus + f.ProjectedYr12MonthlyUSD
		reasons = append(reasons, fmt.Sprintf("surcharge of $%.2f/mo starts in %d days", f.ProjectedYr12MonthlyUSD, f.DaysUntilStandardEOL))
	default:
		score += math.Max(0, 100-float64(f.DaysUntilStandardEOL)/10)
		reasons = append(reasons, "currently in standard support")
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
	case f.State == StateEnabledApproachingEOL || f.State == StateDisabledApproachingEOL:
		f.PriorityTier = PriorityP2Medium
	default:
		f.PriorityTier = PriorityP3Low
	}

	f.PriorityScore = roundCents(score)
	f.PriorityReasons = reasons
}

func fetchMajorLifecycles(ctx context.Context, client RDSAPI) (map[string]MajorLifecycle, []string) {
	result := defaultPostgresLifecycles()
	var warnings []string

	for _, eng := range []string{"postgres", "aurora-postgresql"} {
		var marker *string
		for {
			out, err := client.DescribeDBMajorEngineVersions(ctx, &rds.DescribeDBMajorEngineVersionsInput{
				Engine: aws.String(eng),
				Marker: marker,
			})
			if err != nil {
				warnings = append(warnings, fmt.Sprintf("DescribeDBMajorEngineVersions(%s) failed (%v); using documented AWS release calendar fallback", eng, err))
				break
			}
			for _, mv := range out.DBMajorEngineVersions {
				maj := aws.ToString(mv.MajorEngineVersion)
				if maj == "" {
					continue
				}
				entry := MajorLifecycle{
					Engine:       eng,
					MajorVersion: maj,
				}
				for _, lc := range mv.SupportedEngineLifecycles {
					switch string(lc.LifecycleSupportName) {
					case "open-source-rds-standard-support":
						if lc.LifecycleSupportEndDate != nil {
							t := lc.LifecycleSupportEndDate.UTC()
							entry.StandardSupportEndDate = &t
						}
					case "open-source-rds-extended-support":
						if lc.LifecycleSupportStartDate != nil {
							t := lc.LifecycleSupportStartDate.UTC()
							entry.ExtendedSupportStartDate = &t
							yr3 := t.AddDate(2, 0, 0)
							entry.Year3StartDate = &yr3
						}
						if lc.LifecycleSupportEndDate != nil {
							t := lc.LifecycleSupportEndDate.UTC()
							entry.ExtendedSupportEndDate = &t
						}
					}
				}
				result[eng+":"+maj] = entry
			}
			if out.Marker == nil || *out.Marker == "" {
				break
			}
			marker = out.Marker
		}
	}
	return result, warnings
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
		m[eng+":12"] = mk(eng, "12", "2025-02-28T23:59:59Z", "2025-03-01T00:00:00Z", "2027-03-01T00:00:00Z", "2028-02-29T23:59:59Z")
		m[eng+":13"] = mk(eng, "13", "2026-02-28T23:59:59Z", "2026-03-01T00:00:00Z", "2028-03-01T00:00:00Z", "2029-02-28T23:59:59Z")
		m[eng+":14"] = mk(eng, "14", "2027-02-28T23:59:59Z", "2027-03-01T00:00:00Z", "2029-03-01T00:00:00Z", "2030-02-28T23:59:59Z")
		m[eng+":15"] = mk(eng, "15", "2028-02-29T23:59:59Z", "2028-03-01T00:00:00Z", "2030-03-01T00:00:00Z", "2031-02-28T23:59:59Z")
		m[eng+":16"] = mk(eng, "16", "2029-02-28T23:59:59Z", "2029-03-01T00:00:00Z", "2031-03-01T00:00:00Z", "2032-02-29T23:59:59Z")
		m[eng+":17"] = mk(eng, "17", "2030-02-28T23:59:59Z", "2030-03-01T00:00:00Z", "2032-03-01T00:00:00Z", "2033-02-28T23:59:59Z")
	}
	return m
}

// fetchExactUpgradeTargets preserves exact source minor-version eligibility and selects
// the highest numeric minor target per major version (never falling back across minors).
func fetchExactUpgradeTargets(ctx context.Context, client RDSAPI) map[string][]string {
	exactSets := make(map[string]map[string]bool)
	for _, eng := range []string{"postgres", "aurora-postgresql"} {
		var marker *string
		for {
			out, err := client.DescribeDBEngineVersions(ctx, &rds.DescribeDBEngineVersionsInput{
				Engine: aws.String(eng),
				Marker: marker,
			})
			if err != nil {
				break
			}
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
	return outMap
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

// classifyUpgradeFailureEvent returns (isFailure, origin) where origin is "automatic", "manual", or "unknown".
// It avoids broad substring false positives such as "Major upgrade finished with no errors" or "failover",
// while catching verbatim AWS RDS failure strings such as "can not be completed successfully".
func classifyUpgradeFailureEvent(msg string) (bool, string) {
	lower := strings.ToLower(strings.TrimSpace(msg))
	if !strings.Contains(lower, "upgrade") {
		return false, ""
	}

	hasExplicitNegation := false
	for _, strongNeg := range []string{
		"cannot be upgraded",
		"can not be upgraded",
		"cannot be completed",
		"can not be completed",
		"unable to upgrade",
		"failed to upgrade",
	} {
		if strings.Contains(lower, strongNeg) {
			hasExplicitNegation = true
			break
		}
	}

	if !hasExplicitNegation {
		for _, nonFailure := range []string{
			"no error",
			"no errors",
			"without error",
			"0 error",
			"0 failure",
			"completed successfully",
			"upgrade finished",
			"upgrade complete",
			"pre-check finished",
			"pre-check started",
			"precheck started",
			"upgrade started",
		} {
			if strings.Contains(lower, nonFailure) {
				return false, ""
			}
		}
	}

	matchedFailure := hasExplicitNegation
	if !matchedFailure {
		for _, failPhrase := range []string{
			"failed",
			"failure",
			"rolled back",
			"rollback",
			"aborted",
			"blocked",
			"upgrade error",
			"precheck error",
			"pre-check error",
		} {
			if strings.Contains(lower, failPhrase) {
				matchedFailure = true
				break
			}
		}
	}
	if !matchedFailure {
		return false, ""
	}

	switch {
	case strings.Contains(lower, "manual") || strings.Contains(lower, "user-initiated") || strings.Contains(lower, "user initiated"):
		return true, "manual"
	case strings.Contains(lower, "automatic") || strings.Contains(lower, "auto-upgrade") || strings.Contains(lower, "auto upgrade"):
		return true, "automatic"
	default:
		return true, "unknown"
	}
}

func isUpgradeFailureMessage(msg string) bool {
	ok, _ := classifyUpgradeFailureEvent(msg)
	return ok
}

func fetchFailedUpgradeEvents(ctx context.Context, now time.Time, client RDSAPI) map[string]upgradeFailureEvent {
	events := make(map[string]upgradeFailureEvent)
	start := now.Add(-14 * 24 * time.Hour)
	var marker *string
	for {
		out, err := client.DescribeEvents(ctx, &rds.DescribeEventsInput{
			StartTime: &start,
			Marker:    marker,
		})
		if err != nil {
			break
		}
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
			switch ev.SourceType {
			case rdstypes.SourceTypeDbCluster:
				events["cluster:"+srcID] = rec
			default:
				events["instance:"+srcID] = rec
			}
		}
		if out.Marker == nil || *out.Marker == "" {
			break
		}
		marker = out.Marker
	}
	return events
}

func fetchInstanceAverageACU(ctx context.Context, now time.Time, cw CloudWatchAPI, instanceID string, fallbackMinACU float64) (float64, string) {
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
		if err == nil && len(out.Datapoints) > 0 {
			var sum float64
			var count int
			for _, dp := range out.Datapoints {
				if dp.Average != nil {
					sum += *dp.Average
					count++
				}
			}
			if count > 0 {
				return sum / float64(count), "cloudwatch_7d_instance_avg"
			}
		}
	}
	if fallbackMinACU > 0 {
		return fallbackMinACU, "cluster_min_acu_fallback"
	}
	return 0.5, "default_0.5_acu_fallback"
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
