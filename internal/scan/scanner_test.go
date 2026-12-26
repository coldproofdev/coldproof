package scan

import (
	"context"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch"
	cwtypes "github.com/aws/aws-sdk-go-v2/service/cloudwatch/types"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	rdstypes "github.com/aws/aws-sdk-go-v2/service/rds/types"

	"github.com/coldproofdev/coldproof/internal/pricing"
)

type fakeRDS struct {
	majors    []rdstypes.DBMajorEngineVersion
	versions  []rdstypes.DBEngineVersion
	clusters  []rdstypes.DBCluster
	instances []rdstypes.DBInstance
	events    []rdstypes.Event
}

func (f *fakeRDS) DescribeDBMajorEngineVersions(_ context.Context, in *rds.DescribeDBMajorEngineVersionsInput, _ ...func(*rds.Options)) (*rds.DescribeDBMajorEngineVersionsOutput, error) {
	var filtered []rdstypes.DBMajorEngineVersion
	for _, m := range f.majors {
		if in.Engine == nil || aws.ToString(m.Engine) == aws.ToString(in.Engine) {
			filtered = append(filtered, m)
		}
	}
	return &rds.DescribeDBMajorEngineVersionsOutput{DBMajorEngineVersions: filtered}, nil
}

func (f *fakeRDS) DescribeDBEngineVersions(_ context.Context, in *rds.DescribeDBEngineVersionsInput, _ ...func(*rds.Options)) (*rds.DescribeDBEngineVersionsOutput, error) {
	var filtered []rdstypes.DBEngineVersion
	for _, v := range f.versions {
		if in.Engine == nil || aws.ToString(v.Engine) == aws.ToString(in.Engine) {
			filtered = append(filtered, v)
		}
	}
	return &rds.DescribeDBEngineVersionsOutput{DBEngineVersions: filtered}, nil
}

func (f *fakeRDS) DescribeDBClusters(_ context.Context, _ *rds.DescribeDBClustersInput, _ ...func(*rds.Options)) (*rds.DescribeDBClustersOutput, error) {
	return &rds.DescribeDBClustersOutput{DBClusters: f.clusters}, nil
}

func (f *fakeRDS) DescribeDBInstances(_ context.Context, _ *rds.DescribeDBInstancesInput, _ ...func(*rds.Options)) (*rds.DescribeDBInstancesOutput, error) {
	return &rds.DescribeDBInstancesOutput{DBInstances: f.instances}, nil
}

func (f *fakeRDS) DescribeEvents(_ context.Context, _ *rds.DescribeEventsInput, _ ...func(*rds.Options)) (*rds.DescribeEventsOutput, error) {
	return &rds.DescribeEventsOutput{Events: f.events}, nil
}

type fakeCW struct {
	byInstance map[string]float64
}

func (c *fakeCW) GetMetricStatistics(_ context.Context, in *cloudwatch.GetMetricStatisticsInput, _ ...func(*cloudwatch.Options)) (*cloudwatch.GetMetricStatisticsOutput, error) {
	for _, d := range in.Dimensions {
		if aws.ToString(d.Name) == "DBInstanceIdentifier" {
			if val, ok := c.byInstance[aws.ToString(d.Value)]; ok {
				return &cloudwatch.GetMetricStatisticsOutput{
					Datapoints: []cwtypes.Datapoint{{Average: aws.Float64(val)}},
				}, nil
			}
		}
	}
	return &cloudwatch.GetMetricStatisticsOutput{}, nil
}

type rateAdapter struct{}

func (rateAdapter) GetRatesForMajor(_ context.Context, region, engine, major string) pricing.Rates {
	r := pricing.BaselineRates(region, engine)
	r.MajorVersion = major
	return r
}

func TestScanner_FourLifecycleStates_MultiAZ_And_PerInstanceServerlessACU(t *testing.T) {
	now := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)

	pg13StdEnd := time.Date(2026, 2, 28, 23, 59, 59, 0, time.UTC)
	pg13ExtStart := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	pg13ExtEnd := time.Date(2029, 2, 28, 23, 59, 59, 0, time.UTC)

	pg14StdEnd := time.Date(2027, 2, 28, 23, 59, 59, 0, time.UTC)
	pg14ExtStart := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	pg14ExtEnd := time.Date(2030, 2, 28, 23, 59, 59, 0, time.UTC)

	rdsMock := &fakeRDS{
		majors: []rdstypes.DBMajorEngineVersion{
			{
				Engine:             aws.String("postgres"),
				MajorEngineVersion: aws.String("13"),
				SupportedEngineLifecycles: []rdstypes.SupportedEngineLifecycle{
					{LifecycleSupportName: "open-source-rds-standard-support", LifecycleSupportEndDate: &pg13StdEnd},
					{LifecycleSupportName: "open-source-rds-extended-support", LifecycleSupportStartDate: &pg13ExtStart, LifecycleSupportEndDate: &pg13ExtEnd},
				},
			},
			{
				Engine:             aws.String("postgres"),
				MajorEngineVersion: aws.String("14"),
				SupportedEngineLifecycles: []rdstypes.SupportedEngineLifecycle{
					{LifecycleSupportName: "open-source-rds-standard-support", LifecycleSupportEndDate: &pg14StdEnd},
					{LifecycleSupportName: "open-source-rds-extended-support", LifecycleSupportStartDate: &pg14ExtStart, LifecycleSupportEndDate: &pg14ExtEnd},
				},
			},
			{
				Engine:             aws.String("aurora-postgresql"),
				MajorEngineVersion: aws.String("13"),
				SupportedEngineLifecycles: []rdstypes.SupportedEngineLifecycle{
					{LifecycleSupportName: "open-source-rds-standard-support", LifecycleSupportEndDate: &pg13StdEnd},
					{LifecycleSupportName: "open-source-rds-extended-support", LifecycleSupportStartDate: &pg13ExtStart, LifecycleSupportEndDate: &pg13ExtEnd},
				},
			},
		},
		versions: []rdstypes.DBEngineVersion{
			{
				Engine:        aws.String("postgres"),
				EngineVersion: aws.String("14.13"),
				ValidUpgradeTarget: []rdstypes.UpgradeTarget{
					{EngineVersion: aws.String("16.4"), IsMajorVersionUpgrade: aws.Bool(true)},
					{EngineVersion: aws.String("17.2"), IsMajorVersionUpgrade: aws.Bool(true)},
				},
			},
		},
		clusters: []rdstypes.DBCluster{
			{
				DBClusterIdentifier:    aws.String("aurora-pg13-serverless"),
				Engine:                 aws.String("aurora-postgresql"),
				EngineVersion:          aws.String("13.15"),
				EngineLifecycleSupport: aws.String(LifecycleExtendedEnabled),
				DBClusterParameterGroup: aws.String("custom-aurora-pg13"),
			},
		},
		instances: []rdstypes.DBInstance{
			// 1. Failed automatic upgrade on PG 13 -> P0-CRITICAL #1
			{
				DBInstanceIdentifier:   aws.String("billing-pg13-failed-auto"),
				Engine:                 aws.String("postgres"),
				EngineVersion:          aws.String("13.16"),
				DBInstanceClass:        aws.String("db.m6g.xlarge"), // 4 vCPU * 2 Multi-AZ = 8 vCPU
				MultiAZ:                aws.Bool(true),
				EngineLifecycleSupport: aws.String(LifecycleExtendedEnabled),
				DBParameterGroups: []rdstypes.DBParameterGroupStatus{
					{DBParameterGroupName: aws.String("prod-billing-pg13")},
				},
			},
			// 2. Disabled Extended Support approaching Mar 1, 2027 PG 14 EOL -> P0-CRITICAL #2 (forced auto-upgrade risk!)
			{
				DBInstanceIdentifier:   aws.String("core-pg14-forced-upgrade"),
				Engine:                 aws.String("postgres"),
				EngineVersion:          aws.String("14.13"),
				DBInstanceClass:        aws.String("db.r6g.large"), // 2 vCPU single-AZ
				MultiAZ:                aws.Bool(false),
				EngineLifecycleSupport: aws.String(LifecycleExtendedDisabled),
			},
			// 3. Enabled Extended Support approaching Mar 1, 2027 PG 14 EOL -> P1-HIGH
			{
				DBInstanceIdentifier:   aws.String("analytics-pg14-enabled"),
				Engine:                 aws.String("postgres"),
				EngineVersion:          aws.String("14.13"),
				DBInstanceClass:        aws.String("db.r6g.2xlarge"), // 8 vCPU * 2 Multi-AZ = 16 vCPU
				MultiAZ:                aws.Bool(true),
				EngineLifecycleSupport: aws.String(LifecycleExtendedEnabled),
			},
			// 4. Two Aurora Serverless v2 member instances (writer=6 ACU, reader=4 ACU -> total 10 ACU, NOT 5 ACU average!)
			{
				DBInstanceIdentifier: aws.String("aurora-pg13-writer"),
				DBClusterIdentifier:  aws.String("aurora-pg13-serverless"),
				Engine:               aws.String("aurora-postgresql"),
				EngineVersion:        aws.String("13.15"),
				DBInstanceClass:      aws.String("db.serverless"),
			},
			{
				DBInstanceIdentifier: aws.String("aurora-pg13-reader"),
				DBClusterIdentifier:  aws.String("aurora-pg13-serverless"),
				Engine:               aws.String("aurora-postgresql"),
				EngineVersion:        aws.String("13.15"),
				DBInstanceClass:      aws.String("db.serverless"),
			},
		},
		events: []rdstypes.Event{
			{
				SourceIdentifier: aws.String("billing-pg13-failed-auto"),
				SourceType:       rdstypes.SourceTypeDbInstance,
				Message:          aws.String("Automatic major version upgrade failed during precheck and was rolled back."),
			},
		},
	}

	cwMock := &fakeCW{
		byInstance: map[string]float64{
			"aurora-pg13-writer": 6.0,
			"aurora-pg13-reader": 4.0,
		},
	}

	scanner := NewScanner(rateAdapter{})
	scanner.Now = func() time.Time { return now }

	rep, err := scanner.Scan(context.Background(), []RegionClients{
		{Region: "us-east-1", RDS: rdsMock, CloudWatch: cwMock},
	})
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}

	if rep.TotalTargets != 4 {
		t.Fatalf("expected 4 logical targets, got %d", rep.TotalTargets)
	}
	if rep.FailedAutoUpgradeCount != 1 {
		t.Errorf("expected FailedAutoUpgradeCount=1, got %d", rep.FailedAutoUpgradeCount)
	}
	if rep.ForcedUpgradeRiskCount != 1 {
		t.Errorf("expected ForcedUpgradeRiskCount=1, got %d", rep.ForcedUpgradeRiskCount)
	}

	// Verify #1 ranked priority is the failed auto-upgrade DB, with Multi-AZ standby counted (8 vCPUs * $0.10 * 730 = $584.00/mo).
	first := rep.Findings[0]
	if first.Identifier != "billing-pg13-failed-auto" || first.State != StateFailedAutoUpgrade {
		t.Fatalf("expected rank 1 to be billing-pg13-failed-auto in FAILED_AUTO_UPGRADE, got %s (%s)", first.Identifier, first.State)
	}
	if first.TotalBilledVCPUs != 8 || first.ActiveMonthlyUSD != 584.00 {
		t.Errorf("expected 8 billed vCPUs and $584.00/mo Multi-AZ charge, got %d vCPUs and $%.2f/mo", first.TotalBilledVCPUs, first.ActiveMonthlyUSD)
	}

	// Verify #2 ranked priority is the forced auto-upgrade PG 14 instance (P0-CRITICAL).
	second := rep.Findings[1]
	if second.Identifier != "core-pg14-forced-upgrade" || second.PriorityTier != PriorityP0Critical {
		t.Errorf("expected rank 2 to be core-pg14-forced-upgrade (P0-CRITICAL), got %s (%s)", second.Identifier, second.PriorityTier)
	}

	// Verify Aurora Serverless v2 summed per-instance ACUs (6 + 4 = 10 ACUs * $0.085 * 730 = $620.50/mo) and RehearsalSupported=false.
	var aurora *TargetFinding
	for i := range rep.Findings {
		if rep.Findings[i].Identifier == "aurora-pg13-serverless" {
			aurora = &rep.Findings[i]
		}
	}
	if aurora == nil {
		t.Fatal("missing aurora-pg13-serverless finding")
	}
	if aurora.TotalEstimatedACUs != 10.0 || aurora.ActiveMonthlyUSD != 620.50 {
		t.Errorf("expected 10.0 summed ACUs and $620.50/mo, got %.2f ACUs and $%.2f/mo", aurora.TotalEstimatedACUs, aurora.ActiveMonthlyUSD)
	}
	if aurora.RehearsalSupported {
		t.Errorf("expected RehearsalSupported=false for Aurora cluster in v0.2 scope")
	}
}

func TestScanner_Regressions_PrecheckSuccessEvent_NumericVersionSort_And_AbsentMinor(t *testing.T) {
	now := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	pg14StdEnd := time.Date(2027, 2, 28, 23, 59, 59, 0, time.UTC)
	pg14ExtStart := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	pg14ExtEnd := time.Date(2030, 2, 28, 23, 59, 59, 0, time.UTC)

	rdsMock := &fakeRDS{
		majors: []rdstypes.DBMajorEngineVersion{
			{
				Engine:             aws.String("postgres"),
				MajorEngineVersion: aws.String("14"),
				SupportedEngineLifecycles: []rdstypes.SupportedEngineLifecycle{
					{LifecycleSupportName: "open-source-rds-standard-support", LifecycleSupportEndDate: &pg14StdEnd},
					{LifecycleSupportName: "open-source-rds-extended-support", LifecycleSupportStartDate: &pg14ExtStart, LifecycleSupportEndDate: &pg14ExtEnd},
				},
			},
		},
		versions: []rdstypes.DBEngineVersion{
			{
				Engine:        aws.String("postgres"),
				EngineVersion: aws.String("14.22"),
				ValidUpgradeTarget: []rdstypes.UpgradeTarget{
					{EngineVersion: aws.String("17.9"), IsMajorVersionUpgrade: aws.Bool(true)},
					{EngineVersion: aws.String("17.12"), IsMajorVersionUpgrade: aws.Bool(true)},
				},
			},
		},
		instances: []rdstypes.DBInstance{
			{
				DBInstanceIdentifier:   aws.String("pg14-precheck-ok"),
				Engine:                 aws.String("postgres"),
				EngineVersion:          aws.String("14.22"),
				DBInstanceClass:        aws.String("db.t4g.micro"),
				EngineLifecycleSupport: aws.String(LifecycleExtendedEnabled),
			},
			{
				DBInstanceIdentifier:   aws.String("pg14-absent-minor"),
				Engine:                 aws.String("postgres"),
				EngineVersion:          aws.String("14.99"),
				DBInstanceClass:        aws.String("db.t4g.micro"),
				EngineLifecycleSupport: aws.String(LifecycleExtendedEnabled),
			},
		},
		events: []rdstypes.Event{
			{
				SourceIdentifier: aws.String("pg14-precheck-ok"),
				SourceType:       rdstypes.SourceTypeDbInstance,
				Message:          aws.String("Major upgrade precheck completed successfully"),
			},
		},
	}

	scanner := NewScanner(rateAdapter{})
	scanner.Now = func() time.Time { return now }

	rep, err := scanner.Scan(context.Background(), []RegionClients{{Region: "us-east-1", RDS: rdsMock}})
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}

	byID := make(map[string]TargetFinding)
	for _, f := range rep.Findings {
		byID[f.Identifier] = f
	}

	okDB := byID["pg14-precheck-ok"]
	if okDB.State == StateFailedAutoUpgrade || okDB.RecentFailedUpgradeEvt != "" {
		t.Errorf("positive precheck event falsely flagged as failure: state=%s evt=%q", okDB.State, okDB.RecentFailedUpgradeEvt)
	}
	if !okDB.TargetEligibilityKnown || len(okDB.ValidMajorTargets) != 1 || okDB.ValidMajorTargets[0] != "17.12" {
		t.Errorf("expected numeric latest minor 17.12 (not 17.9), got known=%v targets=%v", okDB.TargetEligibilityKnown, okDB.ValidMajorTargets)
	}

	absentDB := byID["pg14-absent-minor"]
	if absentDB.TargetEligibilityKnown || len(absentDB.ValidMajorTargets) != 0 {
		t.Errorf("absent minor 14.99 must report unknown target eligibility, got known=%v targets=%v", absentDB.TargetEligibilityKnown, absentDB.ValidMajorTargets)
	}

	// Verbatim live AWS RDS failed-upgrade event string captured in Phase 0b ("can not be completed successfully"):
	liveAWSFailMsg := "Database instance is in a state that cannot be upgraded: Postgres cluster is in a state where pg_upgrade can not be completed successfully."
	if ok, origin := classifyUpgradeFailureEvent(liveAWSFailMsg); !ok || origin != "unknown" {
		t.Errorf("expected verbatim AWS RDS failure event %q to match with origin=unknown, got ok=%v origin=%q", liveAWSFailMsg, ok, origin)
	}
	liveAWSPositiveMsg := "The pre-check finished for the DB engine version upgrade."
	if isUpgradeFailureMessage(liveAWSPositiveMsg) {
		t.Errorf("expected positive AWS pre-check event %q NOT to match isUpgradeFailureMessage", liveAWSPositiveMsg)
	}
}

func TestScanner_PG12Year3StepUpForecast_And_FailureOriginSeparation(t *testing.T) {
	now := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)

	pg12StdEnd := time.Date(2025, 2, 28, 23, 59, 59, 0, time.UTC)
	pg12ExtStart := time.Date(2025, 3, 1, 0, 0, 0, 0, time.UTC) // Year 3 starts 2027-03-01 (65 days away!)
	pg12ExtEnd := time.Date(2028, 2, 29, 23, 59, 59, 0, time.UTC)

	pg13StdEnd := time.Date(2026, 2, 28, 23, 59, 59, 0, time.UTC)
	pg13ExtStart := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	pg13ExtEnd := time.Date(2029, 2, 28, 23, 59, 59, 0, time.UTC)

	rdsMock := &fakeRDS{
		majors: []rdstypes.DBMajorEngineVersion{
			{
				Engine:             aws.String("postgres"),
				MajorEngineVersion: aws.String("12"),
				SupportedEngineLifecycles: []rdstypes.SupportedEngineLifecycle{
					{LifecycleSupportName: "open-source-rds-standard-support", LifecycleSupportEndDate: &pg12StdEnd},
					{LifecycleSupportName: "open-source-rds-extended-support", LifecycleSupportStartDate: &pg12ExtStart, LifecycleSupportEndDate: &pg12ExtEnd},
				},
			},
			{
				Engine:             aws.String("postgres"),
				MajorEngineVersion: aws.String("13"),
				SupportedEngineLifecycles: []rdstypes.SupportedEngineLifecycle{
					{LifecycleSupportName: "open-source-rds-standard-support", LifecycleSupportEndDate: &pg13StdEnd},
					{LifecycleSupportName: "open-source-rds-extended-support", LifecycleSupportStartDate: &pg13ExtStart, LifecycleSupportEndDate: &pg13ExtEnd},
				},
			},
		},
		instances: []rdstypes.DBInstance{
			// 1. PG12 approaching Year 3 (2x rate) on 2027-03-01: $146/mo current -> $292/mo Yr3 (+$146/mo upcoming <=90d!)
			{
				DBInstanceIdentifier:   aws.String("pg12-entering-yr3"),
				Engine:                 aws.String("postgres"),
				EngineVersion:          aws.String("12.22"),
				DBInstanceClass:        aws.String("db.t4g.micro"), // 2 vCPU -> $146 Yr1-2, $292 Yr3
				EngineLifecycleSupport: aws.String(LifecycleExtendedEnabled),
			},
			// 2. Post-EOL PG13 with "Major upgrade finished with no errors" -> MUST NOT be flagged as failed!
			{
				DBInstanceIdentifier:   aws.String("pg13-no-errors-event"),
				Engine:                 aws.String("postgres"),
				EngineVersion:          aws.String("13.18"),
				DBInstanceClass:        aws.String("db.t4g.micro"),
				EngineLifecycleSupport: aws.String(LifecycleExtendedEnabled),
			},
			// 3. Post-EOL PG13 with "Manual major upgrade failed" -> EXTENDED_SUPPORT_UPGRADE_FAILED (origin=manual), NOT FAILED_AUTO_UPGRADE!
			{
				DBInstanceIdentifier:   aws.String("pg13-manual-fail"),
				Engine:                 aws.String("postgres"),
				EngineVersion:          aws.String("13.18"),
				DBInstanceClass:        aws.String("db.t4g.micro"),
				EngineLifecycleSupport: aws.String(LifecycleExtendedEnabled),
			},
		},
		events: []rdstypes.Event{
			{
				SourceIdentifier: aws.String("pg13-no-errors-event"),
				SourceType:       rdstypes.SourceTypeDbInstance,
				Message:          aws.String("Major upgrade finished with no errors"),
			},
			{
				SourceIdentifier: aws.String("pg13-manual-fail"),
				SourceType:       rdstypes.SourceTypeDbInstance,
				Message:          aws.String("Manual major upgrade failed"),
			},
		},
	}

	scanner := NewScanner(rateAdapter{})
	scanner.Now = func() time.Time { return now }

	rep, err := scanner.Scan(context.Background(), []RegionClients{{Region: "us-east-1", RDS: rdsMock}})
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}

	// Verify PG12 Year-3 incremental step-up ($292 - $146 = +$146/mo) enters Upcoming90dMonthlyUSD!
	if rep.Upcoming90dMonthlyUSD != 146.00 {
		t.Errorf("expected Upcoming90dMonthlyUSD=146.00 for PG12 Year-3 step-up on March 1, 2027, got %.2f", rep.Upcoming90dMonthlyUSD)
	}
	// Verify FailedAutoUpgradeCount is 0 (neither manual failure nor 'finished with no errors' is an automatic rollback),
	// while RecentUpgradeFailureCount is 1 (only pg13-manual-fail).
	if rep.FailedAutoUpgradeCount != 0 || rep.RecentUpgradeFailureCount != 1 {
		t.Errorf("expected FailedAutoUpgradeCount=0 and RecentUpgradeFailureCount=1, got auto=%d recent=%d", rep.FailedAutoUpgradeCount, rep.RecentUpgradeFailureCount)
	}

	byID := make(map[string]TargetFinding)
	for _, f := range rep.Findings {
		byID[f.Identifier] = f
	}

	if got := byID["pg12-entering-yr3"]; got.ActiveMonthlyUSD != 146.00 || got.ProjectedYr3MonthlyUSD != 292.00 || got.Upcoming90dDeltaMonthlyUSD != 146.00 {
		t.Errorf("unexpected PG12 Year-3 forecast fields: %+v", got)
	}
	if got := byID["pg13-no-errors-event"]; got.State != StateEnabledActiveSurcharge || got.RecentFailedUpgradeEvt != "" {
		t.Errorf("'Major upgrade finished with no errors' falsely flagged as failure: %+v", got)
	}
	if got := byID["pg13-manual-fail"]; got.State != StateExtendedUpgradeFailed || got.RecentUpgradeFailureOrigin != "manual" {
		t.Errorf("'Manual major upgrade failed' must be EXTENDED_SUPPORT_UPGRADE_FAILED with origin=manual, got state=%s origin=%q", got.State, got.RecentUpgradeFailureOrigin)
	}
}

func TestScanner_FollowUpRegressions_PendingMinor_EventEdgeCases_And_FallbackWarnings(t *testing.T) {
	now := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)

	pg13StdEnd := time.Date(2026, 2, 28, 23, 59, 59, 0, time.UTC)
	pg13ExtStart := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	pg13ExtEnd := time.Date(2029, 2, 28, 23, 59, 59, 0, time.UTC)

	pg15StdEnd := time.Date(2028, 2, 29, 23, 59, 59, 0, time.UTC) // ~431 days after 2026-12-26
	pg15ExtStart := time.Date(2028, 3, 1, 0, 0, 0, 0, time.UTC)
	pg15ExtEnd := time.Date(2031, 2, 28, 23, 59, 59, 0, time.UTC)

	rdsMock := &fakeRDS{
		majors: []rdstypes.DBMajorEngineVersion{
			{
				Engine:             aws.String("postgres"),
				MajorEngineVersion: aws.String("13"),
				SupportedEngineLifecycles: []rdstypes.SupportedEngineLifecycle{
					{LifecycleSupportName: "open-source-rds-standard-support", LifecycleSupportEndDate: &pg13StdEnd},
					{LifecycleSupportName: "open-source-rds-extended-support", LifecycleSupportStartDate: &pg13ExtStart, LifecycleSupportEndDate: &pg13ExtEnd},
				},
			},
			{
				Engine:             aws.String("postgres"),
				MajorEngineVersion: aws.String("15"),
				SupportedEngineLifecycles: []rdstypes.SupportedEngineLifecycle{
					{LifecycleSupportName: "open-source-rds-standard-support", LifecycleSupportEndDate: &pg15StdEnd},
					{LifecycleSupportName: "open-source-rds-extended-support", LifecycleSupportStartDate: &pg15ExtStart, LifecycleSupportEndDate: &pg15ExtEnd},
				},
			},
		},
		instances: []rdstypes.DBInstance{
			// 1. Opted-out PG15.15 with minor PG15.16 pending, 431 days before EOL -> MUST NOT be P0-CRITICAL or ForcedUpgradeRisk!
			{
				DBInstanceIdentifier:   aws.String("pg15-minor-pending"),
				Engine:                 aws.String("postgres"),
				EngineVersion:          aws.String("15.15"),
				DBInstanceClass:        aws.String("db.t4g.micro"),
				EngineLifecycleSupport: aws.String(LifecycleExtendedDisabled),
				PendingModifiedValues:  &rdstypes.PendingModifiedValues{EngineVersion: aws.String("15.16")},
			},
			// 2. Opted-out PG15.15 with queued manual major PG16.8 pending, 431 days before EOL -> STANDARD_SUPPORT (queued major), NOT forced AWS auto-upgrade!
			{
				DBInstanceIdentifier:   aws.String("pg15-manual-major-queued"),
				Engine:                 aws.String("postgres"),
				EngineVersion:          aws.String("15.15"),
				DBInstanceClass:        aws.String("db.t4g.micro"),
				EngineLifecycleSupport: aws.String(LifecycleExtendedDisabled),
				PendingModifiedValues:  &rdstypes.PendingModifiedValues{EngineVersion: aws.String("16.8")},
			},
			// 3. Post-EOL PG13 with "Automatic minor version upgrade failed" -> MUST NOT become FAILED_AUTO_UPGRADE!
			{
				DBInstanceIdentifier:   aws.String("pg13-minor-fail"),
				Engine:                 aws.String("postgres"),
				EngineVersion:          aws.String("13.18"),
				DBInstanceClass:        aws.String("db.t4g.micro"),
				EngineLifecycleSupport: aws.String(LifecycleExtendedEnabled),
			},
			// 4. Post-EOL PG13 with "Major upgrade failed with 10 errors" -> MUST match failure (unknown origin), NOT be skipped by "0 error" substring!
			{
				DBInstanceIdentifier:   aws.String("pg13-ten-errors"),
				Engine:                 aws.String("postgres"),
				EngineVersion:          aws.String("13.18"),
				DBInstanceClass:        aws.String("db.t4g.micro"),
				EngineLifecycleSupport: aws.String(LifecycleExtendedEnabled),
			},
			// 5. Post-EOL PG13 with "Automatic major upgrade failed and rollback completed successfully" -> MUST become FAILED_AUTO_UPGRADE!
			{
				DBInstanceIdentifier:   aws.String("pg13-auto-rollback-ok"),
				Engine:                 aws.String("postgres"),
				EngineVersion:          aws.String("13.18"),
				DBInstanceClass:        aws.String("db.t4g.micro"),
				EngineLifecycleSupport: aws.String(LifecycleExtendedEnabled),
			},
		},
		events: []rdstypes.Event{
			{
				SourceIdentifier: aws.String("pg13-minor-fail"),
				SourceType:       rdstypes.SourceTypeDbInstance,
				Message:          aws.String("Automatic minor version upgrade failed"),
			},
			{
				SourceIdentifier: aws.String("pg13-ten-errors"),
				SourceType:       rdstypes.SourceTypeDbInstance,
				Message:          aws.String("Major upgrade failed with 10 errors"),
			},
			{
				SourceIdentifier: aws.String("pg13-auto-rollback-ok"),
				SourceType:       rdstypes.SourceTypeDbInstance,
				Message:          aws.String("Automatic major upgrade failed and rollback completed successfully"),
			},
		},
	}

	scanner := NewScanner(rateAdapter{}) // returns baseline_fallback rates
	scanner.Now = func() time.Time { return now }

	rep, err := scanner.Scan(context.Background(), []RegionClients{{Region: "eu-west-1", RDS: rdsMock}})
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}

	if rep.ForcedUpgradeRiskCount != 0 {
		t.Errorf("expected ForcedUpgradeRiskCount=0 for PG15 431 days before EOL, got %d", rep.ForcedUpgradeRiskCount)
	}
	if rep.FailedAutoUpgradeCount != 1 || rep.RecentUpgradeFailureCount != 2 {
		t.Errorf("expected FailedAutoUpgradeCount=1 (pg13-auto-rollback-ok) and RecentUpgradeFailureCount=2 (+pg13-ten-errors), got auto=%d recent=%d", rep.FailedAutoUpgradeCount, rep.RecentUpgradeFailureCount)
	}
	if len(rep.Warnings) == 0 {
		t.Errorf("expected non-empty fallback pricing warning when baseline_fallback rates are used for eu-west-1")
	}

	byID := make(map[string]TargetFinding)
	for _, f := range rep.Findings {
		byID[f.Identifier] = f
	}

	if got := byID["pg15-minor-pending"]; got.State != StateStandardSupport || got.PriorityTier != PriorityP3Low {
		t.Errorf("PG15.15 with minor 15.16 pending 431d before EOL must be STANDARD_SUPPORT/P3-LOW, got %s/%s", got.State, got.PriorityTier)
	}
	if got := byID["pg15-manual-major-queued"]; got.State != StateStandardSupport || got.PriorityTier != PriorityP3Low {
		t.Errorf("PG15.15 with manual major 16.8 queued 431d before EOL must be STANDARD_SUPPORT/P3-LOW (not forced auto-upgrade), got %s/%s", got.State, got.PriorityTier)
	}
	if got := byID["pg13-minor-fail"]; got.State != StateEnabledActiveSurcharge || got.RecentFailedUpgradeEvt != "" {
		t.Errorf("'Automatic minor version upgrade failed' falsely treated as major upgrade failure: %+v", got)
	}
	if got := byID["pg13-ten-errors"]; got.State != StateExtendedUpgradeFailed || got.RecentUpgradeFailureOrigin != "unknown" {
		t.Errorf("'Major upgrade failed with 10 errors' missed or misclassified: state=%s origin=%q", got.State, got.RecentUpgradeFailureOrigin)
	}
	if got := byID["pg13-auto-rollback-ok"]; got.State != StateFailedAutoUpgrade || got.RecentUpgradeFailureOrigin != "automatic" {
		t.Errorf("'Automatic major upgrade failed and rollback completed successfully' missed: state=%s origin=%q", got.State, got.RecentUpgradeFailureOrigin)
	}
}
