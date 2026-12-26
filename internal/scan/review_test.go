package scan

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	rt "github.com/aws/aws-sdk-go-v2/service/rds/types"
)

type deniedEvents struct{ *fakeRDS }

func (r deniedEvents) DescribeEvents(context.Context, *rds.DescribeEventsInput, ...func(*rds.Options)) (*rds.DescribeEventsOutput, error) {
	return nil, errors.New("AccessDenied - DescribeEvents")
}

type paginatedFailEvents struct{ *fakeRDS }

func (r paginatedFailEvents) DescribeEvents(_ context.Context, in *rds.DescribeEventsInput, _ ...func(*rds.Options)) (*rds.DescribeEventsOutput, error) {
	if in.Marker == nil {
		return &rds.DescribeEventsOutput{
			Events: r.events,
			Marker: aws.String("page-2"),
		}, nil
	}
	return nil, errors.New("Throttling - DescribeEvents page 2")
}

type deniedCalendar struct{ *fakeRDS }

func (r deniedCalendar) DescribeDBMajorEngineVersions(context.Context, *rds.DescribeDBMajorEngineVersionsInput, ...func(*rds.Options)) (*rds.DescribeDBMajorEngineVersionsOutput, error) {
	return nil, errors.New("AccessDenied - DescribeDBMajorEngineVersions")
}

func reviewDB(version string) *fakeRDS {
	return &fakeRDS{instances: []rt.DBInstance{{
		DBInstanceIdentifier:   aws.String("example"),
		Engine:                 aws.String("postgres"),
		EngineVersion:          aws.String(version),
		DBInstanceClass:        aws.String("db.r6g.2xlarge"),
		EngineLifecycleSupport: aws.String(LifecycleExtendedEnabled),
	}}}
}

func reviewScan(client RDSAPI) (*Report, error) {
	s := NewScanner(rateAdapter{})
	s.Now = func() time.Time { return time.Date(2026, 12, 26, 14, 0, 0, 0, time.UTC) }
	return s.Scan(context.Background(), []RegionClients{{Region: "us-east-1", RDS: client}})
}

func TestReviewEventAccess(t *testing.T) {
	db := reviewDB("13.18")
	db.events = []rt.Event{{
		SourceIdentifier: aws.String("example"),
		SourceType:       rt.SourceTypeDbInstance,
		Message:          aws.String("Automatic major version upgrade failed during precheck and was rolled back."),
	}}
	good, err := reviewScan(db)
	if err != nil || good.FailedAutoUpgradeCount != 1 {
		t.Fatalf("expected one failure with readable events, got %+v, err=%v", good, err)
	}
	denied, err := reviewScan(deniedEvents{db})
	if err != nil {
		t.Fatalf("unexpected error when DescribeEvents denied: %v", err)
	}
	if len(denied.RegionCoverage) != 1 || denied.RegionCoverage[0].Events != "missing" {
		t.Errorf("expected RegionCoverage[0].Events=missing, got %+v", denied.RegionCoverage)
	}
	foundWarn := false
	for _, w := range denied.Warnings {
		if strings.Contains(strings.ToLower(w), "event") {
			foundWarn = true
			break
		}
	}
	if !foundWarn {
		t.Errorf("DescribeEvents denied, but no event warning accompanies %d failures: %v", denied.FailedAutoUpgradeCount, denied.Warnings)
	}

	partial, err := reviewScan(paginatedFailEvents{db})
	if err != nil {
		t.Fatalf("unexpected error on DescribeEvents page-2 failure: %v", err)
	}
	if len(partial.RegionCoverage) != 1 || partial.RegionCoverage[0].Events != "partial" {
		t.Errorf("expected RegionCoverage[0].Events=partial on pagination failure, got %+v", partial.RegionCoverage)
	}
}

func TestReviewLifecycleFallback(t *testing.T) {
	partial := reviewDB("13.18")
	partial.majors = []rt.DBMajorEngineVersion{{Engine: aws.String("postgres"), MajorEngineVersion: aws.String("13")}}
	for _, tc := range []struct {
		name   string
		client RDSAPI
		want   float64
	}{
		{"pg13_control", deniedCalendar{reviewDB("13.18")}, 584},
		{"pg13_partial", partial, 584},
		{"pg11_year_three", deniedCalendar{reviewDB("11.22")}, 1168},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rep, err := reviewScan(tc.client)
			if err != nil {
				t.Fatal(err)
			}
			if len(rep.Findings) != 1 {
				t.Fatalf("expected one database, got %d", len(rep.Findings))
			}
			if rep.ActiveMonthlyBurnUSD != tc.want || rep.Findings[0].State != StateEnabledActiveSurcharge {
				t.Errorf("got %s $%.2f, expected active Extended Support $%.2f", rep.Findings[0].State, rep.ActiveMonthlyBurnUSD, tc.want)
			}
		})
	}
}

func TestReviewUnknownLifecycleMarksIncompleteTotalsAndDeduplicatesRegionClients(t *testing.T) {
	unknownDB := reviewDB("99.1")
	s := NewScanner(rateAdapter{})
	s.Now = func() time.Time { return time.Date(2026, 12, 26, 14, 0, 0, 0, time.UTC) }

	rep, err := s.Scan(context.Background(), []RegionClients{
		{Region: "us-east-1", RDS: deniedCalendar{unknownDB}},
		{Region: "US-EAST-1", RDS: deniedCalendar{unknownDB}},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if rep.TotalTargets != 1 {
		t.Fatalf("expected duplicate RegionClients to be deduplicated to 1 target, got %d", rep.TotalTargets)
	}
	if !rep.IncompleteTotals || rep.UnknownLifecycleCount != 1 {
		t.Errorf("expected IncompleteTotals=true and UnknownLifecycleCount=1, got IncompleteTotals=%v UnknownLifecycleCount=%d", rep.IncompleteTotals, rep.UnknownLifecycleCount)
	}
	if rep.Findings[0].State != StateLifecycleUnknown || rep.Findings[0].PriorityTier == PriorityP3Low {
		t.Errorf("expected StateLifecycleUnknown above P3-LOW, got state=%s tier=%s", rep.Findings[0].State, rep.Findings[0].PriorityTier)
	}
}
