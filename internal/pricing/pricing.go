package pricing

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	awspricing "github.com/aws/aws-sdk-go-v2/service/pricing"
	pricingtypes "github.com/aws/aws-sdk-go-v2/service/pricing/types"
)

const (
	HoursPerMonth = 730.0
	HoursPerYear  = 8760.0

	SourcePriceListAPI     = "aws_price_list_api"
	SourceBaselineFallback = "baseline_fallback"

	MatchExactMajor      = "exact_major"
	MatchCrossMajorProxy = "cross_major_proxy"
	MatchBaseline        = "baseline_fallback"
)

// RateProvenance records per-rate source attribution, matched AWS usage types, and whether
// the matched SKU was an exact engine-major match or a cross-major proxy SKU.
type RateProvenance struct {
	Year1To2VCPUSource string `json:"year_1_2_vcpu_source"`
	Year1To2VCPUSKU    string `json:"year_1_2_vcpu_usagetype,omitempty"`
	Year1To2VCPUMatch  string `json:"year_1_2_vcpu_match"`
	Year3VCPUSource    string `json:"year_3_vcpu_source"`
	Year3VCPUSKU       string `json:"year_3_vcpu_usagetype,omitempty"`
	Year3VCPUMatch     string `json:"year_3_vcpu_match"`
	Year1To2ACUSource  string `json:"year_1_2_acu_source"`
	Year1To2ACUSKU     string `json:"year_1_2_acu_usagetype,omitempty"`
	Year1To2ACUMatch   string `json:"year_1_2_acu_match"`
	Year3ACUSource     string `json:"year_3_acu_source"`
	Year3ACUSKU        string `json:"year_3_acu_usagetype,omitempty"`
	Year3ACUMatch      string `json:"year_3_acu_match"`
}

// Rates holds Extended Support hourly USD rates for a specific AWS region, engine, and major version.
type Rates struct {
	Region            string         `json:"region"`
	Engine            string         `json:"engine"`
	MajorVersion      string         `json:"major_version,omitempty"`
	Year1To2PerVCPUHr float64        `json:"year_1_2_per_vcpu_hr"`
	Year3PerVCPUHr    float64        `json:"year_3_per_vcpu_hr"`
	Year1To2PerACUHr  float64        `json:"year_1_2_per_acu_hr,omitempty"`
	Year3PerACUHr     float64        `json:"year_3_per_acu_hr,omitempty"`
	Source            string         `json:"source"` // "aws_price_list_api", "partial_price_list_api", or "baseline_fallback"
	Provenance        RateProvenance `json:"provenance"`
}

// BaselineRates provides documented US East list rates when the AWS Price List API
// is unreachable or omitted from caller IAM permissions.
func BaselineRates(region, engine string) Rates {
	return Rates{
		Region:            region,
		Engine:            engine,
		Year1To2PerVCPUHr: 0.100,
		Year3PerVCPUHr:    0.200,
		Year1To2PerACUHr:  0.085,
		Year3PerACUHr:     0.170,
		Source:            SourceBaselineFallback,
		Provenance: RateProvenance{
			Year1To2VCPUSource: SourceBaselineFallback,
			Year1To2VCPUMatch:  MatchBaseline,
			Year3VCPUSource:    SourceBaselineFallback,
			Year3VCPUMatch:     MatchBaseline,
			Year1To2ACUSource:  SourceBaselineFallback,
			Year1To2ACUMatch:   MatchBaseline,
			Year3ACUSource:     SourceBaselineFallback,
			Year3ACUMatch:      MatchBaseline,
		},
	}
}

// PricingAPI abstracts the AWS Price List Query client (hosted in us-east-1).
type PricingAPI interface {
	GetProducts(ctx context.Context, params *awspricing.GetProductsInput, optFns ...func(*awspricing.Options)) (*awspricing.GetProductsOutput, error)
}

type skuCandidate struct {
	usagetype string
	major     string
	majorNum  int
	usd       float64
	isACU     bool
	isYr12    bool
	isYr3     bool
}

// Provider resolves regional Extended Support rates with per-region/engine SKU caching
// and deterministic per-major selection (independent of GetProducts page order).
type Provider struct {
	client     PricingAPI
	mu         sync.Mutex
	candidates map[string][]skuCandidate
}

func NewProvider(client PricingAPI) *Provider {
	return &Provider{
		client:     client,
		candidates: make(map[string][]skuCandidate),
	}
}

// GetRates resolves rates without a target major (selects highest published major deterministically as proxy).
func (p *Provider) GetRates(ctx context.Context, region, engine string) Rates {
	return p.GetRatesForMajor(ctx, region, engine, "")
}

// GetRatesForMajor prefers an exact major-version SKU (e.g. PostgreSQL14 for major "14")
// and falls back deterministically to the highest published major SKU for that tier as a labeled cross-major proxy.
func (p *Provider) GetRatesForMajor(ctx context.Context, region, engine, majorVersion string) Rates {
	rates := BaselineRates(region, engine)
	rates.MajorVersion = strings.TrimSpace(majorVersion)
	if p.client == nil {
		return rates
	}

	cands, err := p.loadCandidates(ctx, region, engine)
	if err != nil {
		return rates
	}

	return resolveRatesFromCandidates(region, engine, strings.TrimSpace(majorVersion), cands)
}

func (p *Provider) loadCandidates(ctx context.Context, region, engine string) ([]skuCandidate, error) {
	key := region + ":" + strings.ToLower(engine)
	p.mu.Lock()
	if cached, ok := p.candidates[key]; ok {
		p.mu.Unlock()
		return cached, nil
	}
	p.mu.Unlock()

	fetched, err := p.fetchCandidatesFromPriceList(ctx, region, engine)
	if err != nil {
		return nil, err
	}

	p.mu.Lock()
	p.candidates[key] = fetched
	p.mu.Unlock()
	return fetched, nil
}

func (p *Provider) fetchCandidatesFromPriceList(ctx context.Context, region, engine string) ([]skuCandidate, error) {
	isAurora := strings.EqualFold(engine, "aurora-postgresql")
	var cands []skuCandidate
	var nextToken *string

	// Filter directly on usagetype CONTAINS "ExtendedSupport" because AWS tags Aurora Serverless v2
	// Extended Support SKUs (e.g. ExtendedSupport:Yr1-Yr2:ASv2:AuroraPostgreSQL14) with databaseEngine="Any".
	for {
		out, err := p.client.GetProducts(ctx, &awspricing.GetProductsInput{
			ServiceCode: aws.String("AmazonRDS"),
			Filters: []pricingtypes.Filter{
				{
					Type:  pricingtypes.FilterTypeTermMatch,
					Field: aws.String("regionCode"),
					Value: aws.String(region),
				},
				{
					Type:  pricingtypes.FilterTypeContains,
					Field: aws.String("usagetype"),
					Value: aws.String("ExtendedSupport"),
				},
			},
			MaxResults: aws.Int32(100),
			NextToken:  nextToken,
		})
		if err != nil {
			return nil, err
		}

		for _, rawItem := range out.PriceList {
			usagetype, usd, ok := extractExtendedSupportUSD(rawItem)
			if !ok || usd <= 0 {
				continue
			}
			ut := strings.ToLower(usagetype)
			if !strings.Contains(ut, "extendedsupport") {
				continue
			}
			if isAurora {
				if !strings.Contains(ut, "aurorapostgresql") {
					continue
				}
			} else {
				if !strings.Contains(ut, "postgresql") || strings.Contains(ut, "aurorapostgresql") {
					continue
				}
			}

			skuMajor, skuMajorNum := extractUsageTypeMajor(ut)
			cands = append(cands, skuCandidate{
				usagetype: usagetype,
				major:     skuMajor,
				majorNum:  skuMajorNum,
				usd:       usd,
				isACU:     strings.Contains(ut, "asv2") || strings.Contains(ut, "serverless") || strings.Contains(ut, "acu"),
				isYr3:     strings.Contains(ut, "yr3") || strings.Contains(ut, "year3"),
				isYr12:    strings.Contains(ut, "yr1") || strings.Contains(ut, "year1"),
			})
		}

		if out.NextToken == nil || *out.NextToken == "" {
			break
		}
		nextToken = out.NextToken
	}

	return cands, nil
}

func selectBestCandidate(cands []skuCandidate, wantACU, wantYr3 bool, targetMajor string) (skuCandidate, string, bool) {
	var best skuCandidate
	bestMatch := ""
	found := false

	better := func(a skuCandidate, aExact bool, b skuCandidate, bExact bool) bool {
		if aExact != bExact {
			return aExact
		}
		if a.majorNum != b.majorNum {
			return a.majorNum > b.majorNum
		}
		return a.usagetype < b.usagetype
	}

	for _, c := range cands {
		if c.isACU != wantACU {
			continue
		}
		if wantYr3 && !c.isYr3 {
			continue
		}
		if !wantYr3 && !c.isYr12 {
			continue
		}
		cExact := targetMajor != "" && c.major == targetMajor
		bExact := bestMatch == MatchExactMajor
		if !found || better(c, cExact, best, bExact) {
			best = c
			if cExact {
				bestMatch = MatchExactMajor
			} else {
				bestMatch = MatchCrossMajorProxy
			}
			found = true
		}
	}
	return best, bestMatch, found
}

func resolveRatesFromCandidates(region, engine, targetMajor string, cands []skuCandidate) Rates {
	isAurora := strings.EqualFold(engine, "aurora-postgresql")
	rates := BaselineRates(region, engine)
	rates.MajorVersion = targetMajor

	if c, matchKind, ok := selectBestCandidate(cands, false, false, targetMajor); ok {
		rates.Year1To2PerVCPUHr = c.usd
		rates.Provenance.Year1To2VCPUSource = SourcePriceListAPI
		rates.Provenance.Year1To2VCPUSKU = c.usagetype
		rates.Provenance.Year1To2VCPUMatch = matchKind
	}
	if c, matchKind, ok := selectBestCandidate(cands, false, true, targetMajor); ok {
		rates.Year3PerVCPUHr = c.usd
		rates.Provenance.Year3VCPUSource = SourcePriceListAPI
		rates.Provenance.Year3VCPUSKU = c.usagetype
		rates.Provenance.Year3VCPUMatch = matchKind
	}
	if c, matchKind, ok := selectBestCandidate(cands, true, false, targetMajor); ok {
		rates.Year1To2PerACUHr = c.usd
		rates.Provenance.Year1To2ACUSource = SourcePriceListAPI
		rates.Provenance.Year1To2ACUSKU = c.usagetype
		rates.Provenance.Year1To2ACUMatch = matchKind
	}
	if c, matchKind, ok := selectBestCandidate(cands, true, true, targetMajor); ok {
		rates.Year3PerACUHr = c.usd
		rates.Provenance.Year3ACUSource = SourcePriceListAPI
		rates.Provenance.Year3ACUSKU = c.usagetype
		rates.Provenance.Year3ACUMatch = matchKind
	}

	vcpuComplete := rates.Provenance.Year1To2VCPUSource == SourcePriceListAPI &&
		rates.Provenance.Year3VCPUSource == SourcePriceListAPI
	acuComplete := !isAurora || (rates.Provenance.Year1To2ACUSource == SourcePriceListAPI &&
		rates.Provenance.Year3ACUSource == SourcePriceListAPI)
	anyMatched := rates.Provenance.Year1To2VCPUSource == SourcePriceListAPI ||
		rates.Provenance.Year3VCPUSource == SourcePriceListAPI ||
		rates.Provenance.Year1To2ACUSource == SourcePriceListAPI ||
		rates.Provenance.Year3ACUSource == SourcePriceListAPI

	switch {
	case vcpuComplete && acuComplete:
		rates.Source = SourcePriceListAPI
	case anyMatched:
		rates.Source = "partial_price_list_api"
	default:
		rates.Source = SourceBaselineFallback
	}
	return rates
}

func extractUsageTypeMajor(lowerUsageType string) (string, int) {
	idx := strings.LastIndex(lowerUsageType, "postgresql")
	if idx < 0 {
		return "", 0
	}
	rest := lowerUsageType[idx+len("postgresql"):]
	var digits strings.Builder
	for i := 0; i < len(rest); i++ {
		if rest[i] >= '0' && rest[i] <= '9' {
			digits.WriteByte(rest[i])
		} else {
			break
		}
	}
	s := digits.String()
	if s == "" {
		return "", 0
	}
	n, _ := strconv.Atoi(s)
	return s, n
}

type priceListDoc struct {
	Product struct {
		Attributes map[string]string `json:"attributes"`
	} `json:"product"`
	Terms struct {
		OnDemand map[string]struct {
			PriceDimensions map[string]struct {
				PricePerUnit map[string]string `json:"pricePerUnit"`
			} `json:"priceDimensions"`
		} `json:"OnDemand"`
	} `json:"terms"`
}

func extractExtendedSupportUSD(raw string) (usagetype string, usd float64, ok bool) {
	var doc priceListDoc
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		return "", 0, false
	}
	ut := doc.Product.Attributes["usagetype"]
	if ut == "" {
		return "", 0, false
	}
	for _, term := range doc.Terms.OnDemand {
		for _, dim := range term.PriceDimensions {
			if valStr, exists := dim.PricePerUnit["USD"]; exists {
				val, err := strconv.ParseFloat(valStr, 64)
				if err == nil && val > 0 {
					return ut, val, true
				}
			}
		}
	}
	return "", 0, false
}
