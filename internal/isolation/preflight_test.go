package isolation

import (
	"context"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/route53resolver"
	r53types "github.com/aws/aws-sdk-go-v2/service/route53resolver/types"
)

type mockEC2 struct {
	sgRules []ec2types.SecurityGroupRule
	igws    []ec2types.InternetGateway
	rts     []ec2types.RouteTable
}

func (m *mockEC2) DescribeSecurityGroupRules(context.Context, *ec2.DescribeSecurityGroupRulesInput, ...func(*ec2.Options)) (*ec2.DescribeSecurityGroupRulesOutput, error) {
	return &ec2.DescribeSecurityGroupRulesOutput{SecurityGroupRules: m.sgRules}, nil
}
func (m *mockEC2) DescribeInternetGateways(context.Context, *ec2.DescribeInternetGatewaysInput, ...func(*ec2.Options)) (*ec2.DescribeInternetGatewaysOutput, error) {
	return &ec2.DescribeInternetGatewaysOutput{InternetGateways: m.igws}, nil
}
func (m *mockEC2) DescribeNatGateways(context.Context, *ec2.DescribeNatGatewaysInput, ...func(*ec2.Options)) (*ec2.DescribeNatGatewaysOutput, error) {
	return &ec2.DescribeNatGatewaysOutput{}, nil
}
func (m *mockEC2) DescribeVpcPeeringConnections(context.Context, *ec2.DescribeVpcPeeringConnectionsInput, ...func(*ec2.Options)) (*ec2.DescribeVpcPeeringConnectionsOutput, error) {
	return &ec2.DescribeVpcPeeringConnectionsOutput{}, nil
}
func (m *mockEC2) DescribeTransitGatewayVpcAttachments(context.Context, *ec2.DescribeTransitGatewayVpcAttachmentsInput, ...func(*ec2.Options)) (*ec2.DescribeTransitGatewayVpcAttachmentsOutput, error) {
	return &ec2.DescribeTransitGatewayVpcAttachmentsOutput{}, nil
}
func (m *mockEC2) DescribeVpcEndpoints(context.Context, *ec2.DescribeVpcEndpointsInput, ...func(*ec2.Options)) (*ec2.DescribeVpcEndpointsOutput, error) {
	return &ec2.DescribeVpcEndpointsOutput{}, nil
}
func (m *mockEC2) DescribeRouteTables(context.Context, *ec2.DescribeRouteTablesInput, ...func(*ec2.Options)) (*ec2.DescribeRouteTablesOutput, error) {
	return &ec2.DescribeRouteTablesOutput{RouteTables: m.rts}, nil
}

type mockDNS struct {
	failOpen   r53types.FirewallFailOpenStatus
	rules      []r53types.FirewallRule
	pagedRules [][]r53types.FirewallRule
	domains    []string
}

func (d *mockDNS) GetFirewallConfig(context.Context, *route53resolver.GetFirewallConfigInput, ...func(*route53resolver.Options)) (*route53resolver.GetFirewallConfigOutput, error) {
	return &route53resolver.GetFirewallConfigOutput{
		FirewallConfig: &r53types.FirewallConfig{FirewallFailOpen: d.failOpen},
	}, nil
}
func (d *mockDNS) ListFirewallRuleGroupAssociations(context.Context, *route53resolver.ListFirewallRuleGroupAssociationsInput, ...func(*route53resolver.Options)) (*route53resolver.ListFirewallRuleGroupAssociationsOutput, error) {
	return &route53resolver.ListFirewallRuleGroupAssociationsOutput{
		FirewallRuleGroupAssociations: []r53types.FirewallRuleGroupAssociation{
			{
				FirewallRuleGroupId: aws.String("rslvr-frg-1"),
				Status:              r53types.FirewallRuleGroupAssociationStatusComplete,
			},
		},
	}, nil
}
func (d *mockDNS) ListFirewallRules(_ context.Context, in *route53resolver.ListFirewallRulesInput, _ ...func(*route53resolver.Options)) (*route53resolver.ListFirewallRulesOutput, error) {
	if len(d.pagedRules) > 0 {
		pageIdx := 0
		if in.NextToken != nil && *in.NextToken == "page-2" {
			pageIdx = 1
		}
		var next *string
		if pageIdx == 0 && len(d.pagedRules) > 1 {
			next = aws.String("page-2")
		}
		return &route53resolver.ListFirewallRulesOutput{
			FirewallRules: d.pagedRules[pageIdx],
			NextToken:     next,
		}, nil
	}
	if len(d.rules) > 0 {
		return &route53resolver.ListFirewallRulesOutput{FirewallRules: d.rules}, nil
	}
	return &route53resolver.ListFirewallRulesOutput{
		FirewallRules: []r53types.FirewallRule{
			{
				Priority:             aws.Int32(100),
				Action:               r53types.ActionBlock,
				BlockResponse:        r53types.BlockResponseNxdomain,
				FirewallDomainListId: aws.String("rslvr-fdl-1"),
			},
		},
	}, nil
}
func (d *mockDNS) GetFirewallDomainList(context.Context, *route53resolver.GetFirewallDomainListInput, ...func(*route53resolver.Options)) (*route53resolver.GetFirewallDomainListOutput, error) {
	return &route53resolver.GetFirewallDomainListOutput{}, nil
}
func (d *mockDNS) ListFirewallDomains(context.Context, *route53resolver.ListFirewallDomainsInput, ...func(*route53resolver.Options)) (*route53resolver.ListFirewallDomainsOutput, error) {
	return &route53resolver.ListFirewallDomainsOutput{Domains: d.domains}, nil
}

func cleanFixtures() (*mockEC2, *mockDNS) {
	return &mockEC2{
			sgRules: []ec2types.SecurityGroupRule{
				{
					SecurityGroupRuleId: aws.String("sgr-loopback"),
					IsEgress:            aws.Bool(true),
					CidrIpv4:            aws.String("127.0.0.1/32"),
				},
			},
			rts: []ec2types.RouteTable{
				{
					RouteTableId: aws.String("rtb-1"),
					Routes:       []ec2types.Route{{GatewayId: aws.String("local")}},
				},
			},
		}, &mockDNS{
			failOpen: r53types.FirewallFailOpenStatusDisabled,
			domains:  []string{"*."},
		}
}

func TestVerifyRehearsalVPC_CleanAndDriftCases(t *testing.T) {
	ctx := context.Background()

	// 1. Clean air-gapped VPC passes.
	ec2Clean, dnsClean := cleanFixtures()
	if _, err := VerifyRehearsalVPC(ctx, ec2Clean, dnsClean, "vpc-reh", "sg-reh"); err != nil {
		t.Fatalf("expected clean VPC to pass pre-flight, got: %v", err)
	}

	// 2. Drift #1: CloudFormation default 0.0.0.0/0 egress rule present -> ABORT.
	ec2BadSG, dns1 := cleanFixtures()
	ec2BadSG.sgRules = append(ec2BadSG.sgRules, ec2types.SecurityGroupRule{
		SecurityGroupRuleId: aws.String("sgr-open"),
		IsEgress:            aws.Bool(true),
		CidrIpv4:            aws.String("0.0.0.0/0"),
	})
	if _, err := VerifyRehearsalVPC(ctx, ec2BadSG, dns1, "vpc-reh", "sg-reh"); err == nil || !strings.Contains(err.Error(), "security_group_sealed") {
		t.Fatalf("expected SG egress drift error, got: %v", err)
	}

	// 3. Drift #2: Attached Internet Gateway -> ABORT.
	ec2BadIGW, dns2 := cleanFixtures()
	ec2BadIGW.igws = []ec2types.InternetGateway{{InternetGatewayId: aws.String("igw-123")}}
	if _, err := VerifyRehearsalVPC(ctx, ec2BadIGW, dns2, "vpc-reh", "sg-reh"); err == nil || !strings.Contains(err.Error(), "no_internet_gateway") {
		t.Fatalf("expected IGW drift error, got: %v", err)
	}

	// 4. Drift #3: DNS Firewall FailOpen=ENABLED -> ABORT.
	ec2Clean3, dnsFailOpen := cleanFixtures()
	dnsFailOpen.failOpen = r53types.FirewallFailOpenStatusEnabled
	if _, err := VerifyRehearsalVPC(ctx, ec2Clean3, dnsFailOpen, "vpc-reh", "sg-reh"); err == nil || !strings.Contains(err.Error(), "dns_firewall_fail_closed") {
		t.Fatalf("expected DNS Firewall FailOpen drift error, got: %v", err)
	}

	// 5. Drift #4: Higher-priority ALLOW rule (priority 10) preceding wildcard BLOCK (priority 100) -> ABORT.
	ec2Clean4, dnsBypass := cleanFixtures()
	dnsBypass.rules = []r53types.FirewallRule{
		{Priority: aws.Int32(100), Action: r53types.ActionBlock, BlockResponse: r53types.BlockResponseNxdomain, FirewallDomainListId: aws.String("rslvr-fdl-1")},
		{Priority: aws.Int32(10), Action: r53types.ActionAllow, FirewallDomainListId: aws.String("rslvr-fdl-allow")},
	}
	if _, err := VerifyRehearsalVPC(ctx, ec2Clean4, dnsBypass, "vpc-reh", "sg-reh"); err == nil || !strings.Contains(err.Error(), "higher-priority ALLOW") {
		t.Fatalf("expected higher-priority ALLOW rule bypass to fail pre-flight, got: %v", err)
	}

	// 6. Drift #5: Outbound SG rule targeting a PrefixListId -> ABORT.
	ec2PrefixList, dns5 := cleanFixtures()
	ec2PrefixList.sgRules = append(ec2PrefixList.sgRules, ec2types.SecurityGroupRule{
		SecurityGroupRuleId: aws.String("sgr-pl"),
		IsEgress:            aws.Bool(true),
		PrefixListId:        aws.String("pl-63a5400a"),
	})
	if _, err := VerifyRehearsalVPC(ctx, ec2PrefixList, dns5, "vpc-reh", "sg-reh"); err == nil || !strings.Contains(err.Error(), "prefixList=\"pl-63a5400a\"") {
		t.Fatalf("expected PrefixListId egress rule to fail pre-flight, got: %v", err)
	}

	// 7. Drift #6: Wildcard DNS BLOCK restricted to Qtype="AAAA" -> ABORT.
	ec2Clean6, dnsQtype := cleanFixtures()
	dnsQtype.rules = []r53types.FirewallRule{
		{
			Priority:             aws.Int32(100),
			Action:               r53types.ActionBlock,
			BlockResponse:        r53types.BlockResponseNxdomain,
			FirewallDomainListId: aws.String("rslvr-fdl-1"),
			Qtype:                aws.String("AAAA"),
		},
	}
	if _, err := VerifyRehearsalVPC(ctx, ec2Clean6, dnsQtype, "vpc-reh", "sg-reh"); err == nil || !strings.Contains(err.Error(), "dns_firewall_wildcard_block") {
		t.Fatalf("expected Qtype=AAAA-only wildcard block to fail pre-flight, got: %v", err)
	}

	// 8. Drift #7: Higher-priority ALLOW rule hiding on Page 2 of ListFirewallRules -> ABORT.
	ec2Clean7, dnsPaged := cleanFixtures()
	dnsPaged.pagedRules = [][]r53types.FirewallRule{
		{{Priority: aws.Int32(100), Action: r53types.ActionBlock, BlockResponse: r53types.BlockResponseNxdomain, FirewallDomainListId: aws.String("rslvr-fdl-1")}},
		{{Priority: aws.Int32(5), Action: r53types.ActionAllow, FirewallDomainListId: aws.String("rslvr-fdl-allow")}},
	}
	if _, err := VerifyRehearsalVPC(ctx, ec2Clean7, dnsPaged, "vpc-reh", "sg-reh"); err == nil || !strings.Contains(err.Error(), "higher-priority ALLOW") {
		t.Fatalf("expected paginated Page-2 higher-priority ALLOW rule to fail pre-flight, got: %v", err)
	}
}
