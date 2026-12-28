package scan

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	rdstypes "github.com/aws/aws-sdk-go-v2/service/rds/types"
)

type deniedCW struct{}

func (deniedCW) GetMetricStatistics(context.Context, *cloudwatch.GetMetricStatisticsInput, ...func(*cloudwatch.Options)) (*cloudwatch.GetMetricStatisticsOutput, error) {
	return nil, errors.New("AccessDenied: not authorized to perform cloudwatch:GetMetricStatistics")
}

func serverlessFixture() *fakeRDS {
	return &fakeRDS{
		clusters: []rdstypes.DBCluster{{
			DBClusterIdentifier: aws.String("sv2"),
			Engine:              aws.String("aurora-postgresql"),
			EngineVersion:       aws.String("13.20"),
			ServerlessV2ScalingConfiguration: &rdstypes.ServerlessV2ScalingConfigurationInfo{
				MinCapacity: aws.Float64(2),
			},
		}},
		instances: []rdstypes.DBInstance{{
			DBInstanceIdentifier: aws.String("sv2-writer"),
			DBClusterIdentifier:  aws.String("sv2"),
			Engine:               aws.String("aurora-postgresql"),
			EngineVersion:        aws.String("13.20"),
			DBInstanceClass:      aws.String("db.serverless"),
		}},
	}
}

func scanServerless(t *testing.T, cw CloudWatchAPI) *Report {
	t.Helper()
	s := NewScanner(rateAdapter{})
	s.Now = func() time.Time { return time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC) }
	rep, err := s.Scan(context.Background(), []RegionClients{{Region: "us-east-1", RDS: serverlessFixture(), CloudWatch: cw}})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	return rep
}

func acuWarnings(rep *Report) []string {
	var out []string
	for _, w := range rep.Warnings {
		if strings.Contains(w, "ServerlessDatabaseCapacity") {
			out = append(out, w)
		}
	}
	return out
}

func TestServerlessACUFallbackWarnsWhenCloudWatchDenied(t *testing.T) {
	rep := scanServerless(t, deniedCW{})
	f := rep.Findings[0]
	if f.ACUSource != "cluster_min_acu_fallback" || f.TotalEstimatedACUs != 2 {
		t.Fatalf("expected cluster minimum fallback of 2 ACU, got %v from %q", f.TotalEstimatedACUs, f.ACUSource)
	}
	got := acuWarnings(rep)
	if len(got) != 1 {
		t.Fatalf("expected one ACU fallback warning, got %v", rep.Warnings)
	}
	for _, want := range []string{"us-east-1/sv2 member sv2-writer", "AccessDenied", "2.00 ACU", "cluster_min_acu_fallback"} {
		if !strings.Contains(got[0], want) {
			t.Errorf("warning %q is missing %q", got[0], want)
		}
	}
}

func TestServerlessACUFallbackWarnsWhenNoDatapoints(t *testing.T) {
	rep := scanServerless(t, &fakeCW{})
	got := acuWarnings(rep)
	if len(got) != 1 || !strings.Contains(got[0], "no datapoints in the last 7 days") {
		t.Fatalf("expected a no-datapoints warning, got %v", rep.Warnings)
	}
}

func TestServerlessACUFromCloudWatchAddsNoWarning(t *testing.T) {
	rep := scanServerless(t, &fakeCW{byInstance: map[string]float64{"sv2-writer": 4.5}})
	if f := rep.Findings[0]; f.ACUSource != "cloudwatch_7d_instance_avg" || f.TotalEstimatedACUs != 4.5 {
		t.Fatalf("expected CloudWatch average of 4.5 ACU, got %v from %q", f.TotalEstimatedACUs, f.ACUSource)
	}
	if got := acuWarnings(rep); len(got) != 0 {
		t.Fatalf("expected no ACU fallback warning, got %v", got)
	}
}

func TestIncompleteReasons(t *testing.T) {
	complete := &Report{RegionCoverage: []RegionCoverage{{Region: "us-east-1", Events: "complete", Lifecycles: "complete", EngineVersions: "complete"}}}
	if got := complete.IncompleteReasons(); got != nil {
		t.Fatalf("complete report should have no reasons, got %v", got)
	}

	degraded := &Report{
		RegionCoverage: []RegionCoverage{
			{Region: "us-east-1", Events: "missing", Lifecycles: "complete", EngineVersions: "complete"},
			{Region: "eu-west-1", Events: "complete", Lifecycles: "partial_fallback", EngineVersions: "partial"},
		},
		UnknownLifecycleCount: 2,
	}
	want := []string{
		"us-east-1: events=missing",
		"eu-west-1: engine_versions=partial",
		"2 database(s) with unknown lifecycle dates",
	}
	got := degraded.IncompleteReasons()
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("reasons mismatch:\n got %v\nwant %v", got, want)
	}
}

// strictEvents behaves like RDS: it rejects a StartTime that is 14 days old or older by the time
// the request arrives, a few seconds after the scan took its timestamp.
type strictEvents struct {
	*fakeRDS
	scanNow time.Time
}

func (r strictEvents) DescribeEvents(ctx context.Context, in *rds.DescribeEventsInput, opts ...func(*rds.Options)) (*rds.DescribeEventsOutput, error) {
	serverNow := r.scanNow.Add(5 * time.Second)
	if in.StartTime == nil || !in.StartTime.After(serverNow.Add(-14*24*time.Hour)) {
		return nil, errors.New("InvalidParameterCombination: Events occurring more than 14 days in the past are not available.")
	}
	return r.fakeRDS.DescribeEvents(ctx, in, opts...)
}

func TestEventLookbackStaysInsideRDSLimit(t *testing.T) {
	now := time.Date(2026, 12, 26, 14, 0, 0, 0, time.UTC)
	db := reviewDB("13.18")
	db.events = []rdstypes.Event{{
		SourceIdentifier: aws.String("example"),
		SourceType:       rdstypes.SourceTypeDbInstance,
		Message:          aws.String("Automatic major version upgrade failed during precheck and was rolled back."),
	}}
	rep, err := reviewScan(strictEvents{db, now})
	if err != nil {
		t.Fatal(err)
	}
	if rep.RegionCoverage[0].Events != "complete" || rep.FailedAutoUpgradeCount != 1 {
		t.Fatalf("events should be readable: coverage=%+v failed=%d warnings=%v", rep.RegionCoverage, rep.FailedAutoUpgradeCount, rep.Warnings)
	}
}

func lifecycleWarnings(rep *Report) []string {
	var out []string
	for _, w := range rep.Warnings {
		if strings.Contains(w, "omitted lifecycle dates") {
			out = append(out, w)
		}
	}
	return out
}

func TestOmittedLifecycleDatesOnlyReportedForMajorsInUse(t *testing.T) {
	// AWS answers for PG 13 and 18 but gives no dates for either.
	majors := []rdstypes.DBMajorEngineVersion{
		{Engine: aws.String("postgres"), MajorEngineVersion: aws.String("13")},
		{Engine: aws.String("postgres"), MajorEngineVersion: aws.String("18")},
	}

	unused := reviewDB("16.4")
	unused.majors = majors
	rep, err := reviewScan(unused)
	if err != nil {
		t.Fatal(err)
	}
	if rep.RegionCoverage[0].Lifecycles != "complete" || len(lifecycleWarnings(rep)) != 0 {
		t.Fatalf("no scanned database runs 13 or 18, expected a clean report, got %+v %v", rep.RegionCoverage, rep.Warnings)
	}

	used := reviewDB("13.18")
	used.majors = majors
	rep, err = reviewScan(used)
	if err != nil {
		t.Fatal(err)
	}
	if rep.RegionCoverage[0].Lifecycles != "partial_fallback" {
		t.Fatalf("expected partial_fallback when a scanned database relies on calendar dates, got %+v", rep.RegionCoverage)
	}
	if got := lifecycleWarnings(rep); len(got) != 1 || !strings.Contains(got[0], "postgres 13") {
		t.Fatalf("expected one lifecycle warning naming postgres 13 only, got %v", rep.Warnings)
	}
	if got := rep.IncompleteReasons(); got != nil {
		t.Fatalf("calendar fallback still yields dates, so it must not make the report incomplete: %v", got)
	}
}
