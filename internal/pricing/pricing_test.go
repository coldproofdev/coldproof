package pricing

import (
	"context"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	awspricing "github.com/aws/aws-sdk-go-v2/service/pricing"
)

type pagedPricingMock struct {
	pages [][]string
}

func (m *pagedPricingMock) GetProducts(_ context.Context, in *awspricing.GetProductsInput, _ ...func(*awspricing.Options)) (*awspricing.GetProductsOutput, error) {
	idx := 0
	if in.NextToken != nil && *in.NextToken == "page-2" {
		idx = 1
	}
	var next *string
	if idx == 0 && len(m.pages) > 1 {
		next = aws.String("page-2")
	}
	return &awspricing.GetProductsOutput{
		PriceList: m.pages[idx],
		NextToken: next,
	}, nil
}

func skuJSON(usagetype, usd string) string {
	return `{"product":{"attributes":{"usagetype":"` + usagetype + `"}},"terms":{"OnDemand":{"T1":{"priceDimensions":{"D1":{"pricePerUnit":{"USD":"` + usd + `"}}}}}}}`
}

func TestProvider_PaginationAndPerRateProvenance_RealAWSSKUNames(t *testing.T) {
	// Case 1: Only Year-3 PostgreSQL SKU on page 1 -> Year-1/2 MUST report baseline_fallback.
	partial := NewProvider(&pagedPricingMock{
		pages: [][]string{
			{skuJSON("ExtendedSupport:Yr3:PostgreSQL13", "0.240")},
		},
	})
	rPartial := partial.GetRates(context.Background(), "us-east-1", "postgres")
	if rPartial.Source != "partial_price_list_api" {
		t.Errorf("expected overall source partial_price_list_api, got %q", rPartial.Source)
	}
	if rPartial.Provenance.Year1To2VCPUSource != SourceBaselineFallback {
		t.Errorf("expected Year1To2VCPUSource=%s, got %q", SourceBaselineFallback, rPartial.Provenance.Year1To2VCPUSource)
	}
	if rPartial.Provenance.Year3VCPUSource != SourcePriceListAPI || rPartial.Year3PerVCPUHr != 0.240 {
		t.Errorf("expected Year3 from API at 0.240, got %+v", rPartial)
	}

	// Case 2: Aurora PostgreSQL provisioned + ASv2 (Serverless v2) SKUs across 2 pages must NOT overwrite vCPU with ASv2 rate!
	aurora := NewProvider(&pagedPricingMock{
		pages: [][]string{
			{
				skuJSON("ExtendedSupport:Yr1-Yr2:AuroraPostgreSQL13", "0.100"),
				skuJSON("ExtendedSupport:Yr1-Yr2:ASv2:AuroraPostgreSQL14", "0.085"),
			},
			{
				skuJSON("ExtendedSupport:Yr3:AuroraPostgreSQL13", "0.200"),
				skuJSON("ExtendedSupport:Yr3:ASv2:AuroraPostgreSQL14", "0.170"),
			},
		},
	})
	rAurora := aurora.GetRates(context.Background(), "us-east-1", "aurora-postgresql")
	if rAurora.Source != SourcePriceListAPI {
		t.Fatalf("expected full aws_price_list_api for Aurora PG, got %q (%+v)", rAurora.Source, rAurora.Provenance)
	}
	if rAurora.Year1To2PerVCPUHr != 0.100 || rAurora.Year1To2PerACUHr != 0.085 {
		t.Errorf("ASv2 rate collided with vCPU rate: vcpu=%.3f acu=%.3f", rAurora.Year1To2PerVCPUHr, rAurora.Year1To2PerACUHr)
	}
}

func TestProvider_UnequalMajorRates_OrderIndependent_And_ProxyProvenance(t *testing.T) {
	forwardPages := [][]string{
		{
			skuJSON("USE1-ExtendedSupport:Yr1-Yr2:PostgreSQL11", "0.115"),
			skuJSON("USE1-ExtendedSupport:Yr3:PostgreSQL11", "0.230"),
		},
		{
			skuJSON("USE1-ExtendedSupport:Yr1-Yr2:PostgreSQL14", "0.100"),
			skuJSON("USE1-ExtendedSupport:Yr3:PostgreSQL12", "0.200"),
		},
	}
	reversedPages := [][]string{
		forwardPages[1],
		forwardPages[0],
	}

	fwd := NewProvider(&pagedPricingMock{pages: forwardPages})
	rev := NewProvider(&pagedPricingMock{pages: reversedPages})

	// 1. Exact major 14 Yr1-2 must pick PostgreSQL14 ($0.100) regardless of page order,
	// while Yr3 (no PostgreSQL14 Yr3 SKU published yet) must deterministically pick highest major PostgreSQL12 ($0.200)
	// and explicitly label Year3VCPUMatch == "cross_major_proxy"!
	r14Fwd := fwd.GetRatesForMajor(context.Background(), "us-east-1", "postgres", "14")
	r14Rev := rev.GetRatesForMajor(context.Background(), "us-east-1", "postgres", "14")

	if r14Fwd != r14Rev {
		t.Fatalf("reversed page order changed resolved rates:\nfwd=%+v\nrev=%+v", r14Fwd, r14Rev)
	}
	if r14Fwd.Year1To2PerVCPUHr != 0.100 || r14Fwd.Provenance.Year1To2VCPUMatch != MatchExactMajor {
		t.Errorf("expected exact major 14 Yr1-2 ($0.100, exact_major), got %.3f (%s)", r14Fwd.Year1To2PerVCPUHr, r14Fwd.Provenance.Year1To2VCPUMatch)
	}
	if r14Fwd.Year3PerVCPUHr != 0.200 || r14Fwd.Provenance.Year3VCPUMatch != MatchCrossMajorProxy || r14Fwd.Provenance.Year3VCPUSKU != "USE1-ExtendedSupport:Yr3:PostgreSQL12" {
		t.Errorf("expected deterministic PG12 Yr3 proxy ($0.200, cross_major_proxy), got %.3f (%+v)", r14Fwd.Year3PerVCPUHr, r14Fwd.Provenance)
	}

	// 2. Requesting major 11 must pick PostgreSQL11 ($0.115 / $0.230) in both page orders!
	r11Fwd := fwd.GetRatesForMajor(context.Background(), "us-east-1", "postgres", "11")
	r11Rev := rev.GetRatesForMajor(context.Background(), "us-east-1", "postgres", "11")
	if r11Fwd != r11Rev || r11Fwd.Year1To2PerVCPUHr != 0.115 || r11Fwd.Year3PerVCPUHr != 0.230 {
		t.Errorf("expected exact major 11 ($0.115/$0.230) in both page orders, got fwd=%+v rev=%+v", r11Fwd, r11Rev)
	}
}
