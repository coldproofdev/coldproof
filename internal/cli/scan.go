package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/pricing"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	"github.com/spf13/cobra"

	cppricing "github.com/coldproofdev/coldproof/internal/pricing"
	"github.com/coldproofdev/coldproof/internal/report"
	"github.com/coldproofdev/coldproof/internal/scan"
)

// ErrIncompleteReport is returned after a report has been written when a supporting lookup did not
// fully succeed, so the report may understate cost or risk. The process exits with code 2.
var ErrIncompleteReport = errors.New("report written but incomplete")

func newScanCmd() *cobra.Command {
	var (
		regionsFlag     string
		allRegions      bool
		profile         string
		format          string
		outPath         string
		skipPricing     bool
		allowIncomplete bool
	)

	cmd := &cobra.Command{
		Use:   "scan",
		Short: "Read-only audit of RDS & Aurora PostgreSQL Extended Support cost, forced-upgrade risk, and upgrade priority",
		RunE: func(cmd *cobra.Command, _ []string) (runErr error) {
			ctx := cmd.Context()

			var loadOpts []func(*awsconfig.LoadOptions) error
			if profile != "" {
				loadOpts = append(loadOpts, awsconfig.WithSharedConfigProfile(profile))
			}
			baseCfg, err := awsconfig.LoadDefaultConfig(ctx, loadOpts...)
			if err != nil {
				return fmt.Errorf("load AWS config: %w", err)
			}

			regions, err := resolveRegions(ctx, baseCfg, regionsFlag, allRegions)
			if err != nil {
				return err
			}

			var rateProvider scan.RateProvider
			if skipPricing {
				rateProvider = cppricing.NewProvider(nil)
			} else {
				// AWS Price List Query API endpoint is hosted in us-east-1.
				pricingCfg := baseCfg.Copy()
				pricingCfg.Region = "us-east-1"
				rateProvider = cppricing.NewProvider(pricing.NewFromConfig(pricingCfg))
			}

			regionClients := make([]scan.RegionClients, 0, len(regions))
			for _, reg := range regions {
				rcfg := baseCfg.Copy()
				rcfg.Region = reg
				regionClients = append(regionClients, scan.RegionClients{
					Region:     reg,
					RDS:        rds.NewFromConfig(rcfg),
					CloudWatch: cloudwatch.NewFromConfig(rcfg),
				})
			}

			scanner := scan.NewScanner(rateProvider)
			rep, err := scanner.Scan(ctx, regionClients)
			if err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			if outPath != "" {
				f, createErr := os.Create(outPath)
				if createErr != nil {
					return fmt.Errorf("create output file %q: %w", outPath, createErr)
				}
				defer func() {
					if cerr := f.Close(); cerr != nil && runErr == nil {
						runErr = fmt.Errorf("close output file %q: %w", outPath, cerr)
					}
				}()
				out = f
			}

			switch strings.ToLower(format) {
			case "json":
				err = report.WriteJSON(out, rep)
			case "table", "text":
				err = report.WriteTable(out, rep)
			default:
				return fmt.Errorf("unsupported --format %q (expected table or json)", format)
			}
			if err != nil {
				return err
			}
			if reasons := rep.IncompleteReasons(); len(reasons) > 0 && !allowIncomplete {
				return fmt.Errorf("%w (%s); pass --allow-incomplete to exit 0", ErrIncompleteReport, strings.Join(reasons, "; "))
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&regionsFlag, "regions", "", "Comma-separated AWS regions to scan (defaults to current AWS config region or us-east-1)")
	cmd.Flags().BoolVar(&allRegions, "all-regions", false, "Discover and scan all enabled AWS regions via ec2:DescribeRegions")
	cmd.Flags().StringVar(&profile, "profile", "", "AWS shared config profile name")
	cmd.Flags().StringVar(&format, "format", "table", "Output format: table or json")
	cmd.Flags().StringVar(&outPath, "out", "", "Optional file path to write output")
	cmd.Flags().BoolVar(&skipPricing, "offline-rates", false, "Use documented baseline US rates without calling pricing:GetProducts")

	cmd.Flags().BoolVar(&allowIncomplete, "allow-incomplete", false, "Exit 0 even when a supporting lookup failed and the report is incomplete (default: exit 2)")

	return cmd
}

func resolveRegions(ctx context.Context, cfg aws.Config, regionsFlag string, allRegions bool) ([]string, error) {
	if regionsFlag != "" {
		var regions []string
		seen := make(map[string]bool)
		for _, part := range strings.Split(regionsFlag, ",") {
			r := strings.ToLower(strings.TrimSpace(part))
			if r != "" && !seen[r] {
				seen[r] = true
				regions = append(regions, r)
			}
		}
		if len(regions) == 0 {
			return nil, fmt.Errorf("--regions contained no valid region names")
		}
		return regions, nil
	}

	if allRegions {
		bootstrapCfg := cfg.Copy()
		if bootstrapCfg.Region == "" {
			bootstrapCfg.Region = "us-east-1"
		}
		ec2Client := ec2.NewFromConfig(bootstrapCfg)
		out, err := ec2Client.DescribeRegions(ctx, &ec2.DescribeRegionsInput{
			AllRegions: aws.Bool(false),
		})
		if err != nil {
			return nil, fmt.Errorf("discover enabled AWS regions (ec2:DescribeRegions): %w", err)
		}
		var regions []string
		seen := make(map[string]bool)
		for _, r := range out.Regions {
			name := strings.ToLower(strings.TrimSpace(aws.ToString(r.RegionName)))
			if name != "" && !seen[name] {
				seen[name] = true
				regions = append(regions, name)
			}
		}
		return regions, nil
	}

	if r := strings.ToLower(strings.TrimSpace(cfg.Region)); r != "" {
		return []string{r}, nil
	}
	return []string{"us-east-1"}, nil
}
