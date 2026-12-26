package isolation

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/route53resolver"
	r53types "github.com/aws/aws-sdk-go-v2/service/route53resolver/types"
)

// EC2API is the read-only EC2 surface used to verify zero bootstrap drift on the Rehearsal VPC.
type EC2API interface {
	DescribeSecurityGroupRules(ctx context.Context, params *ec2.DescribeSecurityGroupRulesInput, optFns ...func(*ec2.Options)) (*ec2.DescribeSecurityGroupRulesOutput, error)
	DescribeInternetGateways(ctx context.Context, params *ec2.DescribeInternetGatewaysInput, optFns ...func(*ec2.Options)) (*ec2.DescribeInternetGatewaysOutput, error)
	DescribeNatGateways(ctx context.Context, params *ec2.DescribeNatGatewaysInput, optFns ...func(*ec2.Options)) (*ec2.DescribeNatGatewaysOutput, error)
	DescribeVpcPeeringConnections(ctx context.Context, params *ec2.DescribeVpcPeeringConnectionsInput, optFns ...func(*ec2.Options)) (*ec2.DescribeVpcPeeringConnectionsOutput, error)
	DescribeTransitGatewayVpcAttachments(ctx context.Context, params *ec2.DescribeTransitGatewayVpcAttachmentsInput, optFns ...func(*ec2.Options)) (*ec2.DescribeTransitGatewayVpcAttachmentsOutput, error)
	DescribeVpcEndpoints(ctx context.Context, params *ec2.DescribeVpcEndpointsInput, optFns ...func(*ec2.Options)) (*ec2.DescribeVpcEndpointsOutput, error)
	DescribeRouteTables(ctx context.Context, params *ec2.DescribeRouteTablesInput, optFns ...func(*ec2.Options)) (*ec2.DescribeRouteTablesOutput, error)
}

// DNSFirewallAPI is the read-only Route 53 Resolver surface used to verify fail-closed DNS blocking.
type DNSFirewallAPI interface {
	GetFirewallConfig(ctx context.Context, params *route53resolver.GetFirewallConfigInput, optFns ...func(*route53resolver.Options)) (*route53resolver.GetFirewallConfigOutput, error)
	ListFirewallRuleGroupAssociations(ctx context.Context, params *route53resolver.ListFirewallRuleGroupAssociationsInput, optFns ...func(*route53resolver.Options)) (*route53resolver.ListFirewallRuleGroupAssociationsOutput, error)
	ListFirewallRules(ctx context.Context, params *route53resolver.ListFirewallRulesInput, optFns ...func(*route53resolver.Options)) (*route53resolver.ListFirewallRulesOutput, error)
	GetFirewallDomainList(ctx context.Context, params *route53resolver.GetFirewallDomainListInput, optFns ...func(*route53resolver.Options)) (*route53resolver.GetFirewallDomainListOutput, error)
	ListFirewallDomains(ctx context.Context, params *route53resolver.ListFirewallDomainsInput, optFns ...func(*route53resolver.Options)) (*route53resolver.ListFirewallDomainsOutput, error)
}

// CheckResult reports individual pre-flight drift checks on the Rehearsal VPC.
type CheckResult struct {
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail"`
}

// VerifyRehearsalVPC aborts before RestoreDBInstanceFromDBSnapshot if any network or DNS
// isolation control on the Rehearsal VPC has drifted.
func VerifyRehearsalVPC(ctx context.Context, ec2Client EC2API, dnsClient DNSFirewallAPI, vpcID, securityGroupID string) ([]CheckResult, error) {
	if vpcID == "" || securityGroupID == "" {
		return nil, fmt.Errorf("vpcID and securityGroupID are required")
	}

	var results []CheckResult
	var failures []string
	record := func(name string, passed bool, detail string) {
		results = append(results, CheckResult{Name: name, Passed: passed, Detail: detail})
		if !passed {
			failures = append(failures, fmt.Sprintf("%s: %s", name, detail))
		}
	}

	// 1. Security Group rules (paginated): 0 inbound, only recognized IPv4/IPv6 loopback outbound.
	var allSGRules []ec2types.SecurityGroupRule
	var sgNextToken *string
	for {
		sgOut, err := ec2Client.DescribeSecurityGroupRules(ctx, &ec2.DescribeSecurityGroupRulesInput{
			Filters: []ec2types.Filter{
				{Name: aws.String("group-id"), Values: []string{securityGroupID}},
			},
			NextToken: sgNextToken,
		})
		if err != nil {
			return nil, fmt.Errorf("describe security group rules: %w", err)
		}
		allSGRules = append(allSGRules, sgOut.SecurityGroupRules...)
		if sgOut.NextToken == nil || *sgOut.NextToken == "" {
			break
		}
		sgNextToken = sgOut.NextToken
	}

	var badRules []string
	for _, r := range allSGRules {
		if !aws.ToBool(r.IsEgress) {
			badRules = append(badRules, fmt.Sprintf("inbound rule %s present", aws.ToString(r.SecurityGroupRuleId)))
			continue
		}
		cidr4 := aws.ToString(r.CidrIpv4)
		cidr6 := aws.ToString(r.CidrIpv6)
		refSG := ""
		if r.ReferencedGroupInfo != nil {
			refSG = aws.ToString(r.ReferencedGroupInfo.GroupId)
		}
		pl := aws.ToString(r.PrefixListId)
		isIPv4Loop := cidr4 == "127.0.0.1/32" && cidr6 == "" && refSG == "" && pl == ""
		isIPv6Loop := cidr6 == "::1/128" && cidr4 == "" && refSG == "" && pl == ""
		if !isIPv4Loop && !isIPv6Loop {
			badRules = append(badRules, fmt.Sprintf("non-loopback egress rule %s (cidr4=%q cidr6=%q refSG=%q prefixList=%q)", aws.ToString(r.SecurityGroupRuleId), cidr4, cidr6, refSG, pl))
		}
	}
	if len(badRules) == 0 {
		record("security_group_sealed", true, "0 inbound rules and no routable egress rules")
	} else {
		record("security_group_sealed", false, strings.Join(badRules, "; "))
	}

	// 2. Zero Internet Gateways attached to VPC.
	igwOut, err := ec2Client.DescribeInternetGateways(ctx, &ec2.DescribeInternetGatewaysInput{
		Filters: []ec2types.Filter{{Name: aws.String("attachment.vpc-id"), Values: []string{vpcID}}},
	})
	if err != nil {
		return nil, fmt.Errorf("describe internet gateways: %w", err)
	}
	record("no_internet_gateway", len(igwOut.InternetGateways) == 0, fmt.Sprintf("attached IGWs=%d", len(igwOut.InternetGateways)))

	// 3. Zero active NAT Gateways.
	natOut, err := ec2Client.DescribeNatGateways(ctx, &ec2.DescribeNatGatewaysInput{
		Filter: []ec2types.Filter{{Name: aws.String("vpc-id"), Values: []string{vpcID}}},
	})
	if err != nil {
		return nil, fmt.Errorf("describe NAT gateways: %w", err)
	}
	activeNAT := 0
	for _, ng := range natOut.NatGateways {
		if ng.State != ec2types.NatGatewayStateDeleted {
			activeNAT++
		}
	}
	record("no_nat_gateway", activeNAT == 0, fmt.Sprintf("non-deleted NAT gateways=%d", activeNAT))

	// 4. Zero VPC Peering connections (requester or accepter).
	var activePeers int
	for _, filterName := range []string{"requester-vpc-info.vpc-id", "accepter-vpc-info.vpc-id"} {
		peerOut, peerErr := ec2Client.DescribeVpcPeeringConnections(ctx, &ec2.DescribeVpcPeeringConnectionsInput{
			Filters: []ec2types.Filter{{Name: aws.String(filterName), Values: []string{vpcID}}},
		})
		if peerErr != nil {
			return nil, fmt.Errorf("describe VPC peering (%s): %w", filterName, peerErr)
		}
		for _, pc := range peerOut.VpcPeeringConnections {
			code := pc.Status.Code
			if code != ec2types.VpcPeeringConnectionStateReasonCodeDeleted &&
				code != ec2types.VpcPeeringConnectionStateReasonCodeRejected &&
				code != ec2types.VpcPeeringConnectionStateReasonCodeFailed &&
				code != ec2types.VpcPeeringConnectionStateReasonCodeExpired {
				activePeers++
			}
		}
	}
	record("no_vpc_peering", activePeers == 0, fmt.Sprintf("active/pending VPC peerings=%d", activePeers))

	// 5. Zero Transit Gateway attachments.
	tgwOut, err := ec2Client.DescribeTransitGatewayVpcAttachments(ctx, &ec2.DescribeTransitGatewayVpcAttachmentsInput{
		Filters: []ec2types.Filter{{Name: aws.String("vpc-id"), Values: []string{vpcID}}},
	})
	if err != nil {
		return nil, fmt.Errorf("describe TGW attachments: %w", err)
	}
	activeTGW := 0
	for _, att := range tgwOut.TransitGatewayVpcAttachments {
		if att.State != ec2types.TransitGatewayAttachmentStateDeleted {
			activeTGW++
		}
	}
	record("no_transit_gateway", activeTGW == 0, fmt.Sprintf("non-deleted TGW attachments=%d", activeTGW))

	// 6. Zero VPC Endpoints.
	vpceOut, err := ec2Client.DescribeVpcEndpoints(ctx, &ec2.DescribeVpcEndpointsInput{
		Filters: []ec2types.Filter{{Name: aws.String("vpc-id"), Values: []string{vpcID}}},
	})
	if err != nil {
		return nil, fmt.Errorf("describe VPC endpoints: %w", err)
	}
	activeVPCE := 0
	for _, ep := range vpceOut.VpcEndpoints {
		if ep.State != ec2types.StateDeleted {
			activeVPCE++
		}
	}
	record("no_vpc_endpoints", activeVPCE == 0, fmt.Sprintf("non-deleted VPC endpoints=%d", activeVPCE))

	// 7. Route tables contain strictly local routes.
	rtOut, err := ec2Client.DescribeRouteTables(ctx, &ec2.DescribeRouteTablesInput{
		Filters: []ec2types.Filter{{Name: aws.String("vpc-id"), Values: []string{vpcID}}},
	})
	if err != nil {
		return nil, fmt.Errorf("describe route tables: %w", err)
	}
	var nonLocalRoutes []string
	for _, rt := range rtOut.RouteTables {
		for _, route := range rt.Routes {
			gw := aws.ToString(route.GatewayId)
			if gw != "local" {
				nonLocalRoutes = append(nonLocalRoutes, fmt.Sprintf("%s->%s", aws.ToString(rt.RouteTableId), gw))
			}
		}
	}
	record("local_only_routes", len(rtOut.RouteTables) > 0 && len(nonLocalRoutes) == 0,
		fmt.Sprintf("route_tables=%d non_local_routes=%v", len(rtOut.RouteTables), nonLocalRoutes))

	// 8. Route 53 DNS Firewall fail-closed + wildcard BLOCK rule active on VPC.
	fwCfg, err := dnsClient.GetFirewallConfig(ctx, &route53resolver.GetFirewallConfigInput{
		ResourceId: aws.String(vpcID),
	})
	if err != nil {
		return nil, fmt.Errorf("get DNS firewall config: %w", err)
	}
	failOpenDisabled := fwCfg.FirewallConfig != nil && fwCfg.FirewallConfig.FirewallFailOpen == r53types.FirewallFailOpenStatusDisabled
	record("dns_firewall_fail_closed", failOpenDisabled, fmt.Sprintf("FirewallFailOpen=%v", fwCfg.FirewallConfig.FirewallFailOpen))

	var assocs []r53types.FirewallRuleGroupAssociation
	var assocToken *string
	for {
		assocOut, err := dnsClient.ListFirewallRuleGroupAssociations(ctx, &route53resolver.ListFirewallRuleGroupAssociationsInput{
			VpcId:     aws.String(vpcID),
			NextToken: assocToken,
		})
		if err != nil {
			return nil, fmt.Errorf("list DNS firewall associations: %w", err)
		}
		assocs = append(assocs, assocOut.FirewallRuleGroupAssociations...)
		if assocOut.NextToken == nil || *assocOut.NextToken == "" {
			break
		}
		assocToken = assocOut.NextToken
	}

	sort.Slice(assocs, func(i, j int) bool {
		return aws.ToInt32(assocs[i].Priority) < aws.ToInt32(assocs[j].Priority)
	})

	wildcardBlocked := false
	precedingBypass := ""
	for _, assoc := range assocs {
		if assoc.Status != r53types.FirewallRuleGroupAssociationStatusComplete {
			continue
		}
		var rules []r53types.FirewallRule
		var ruleToken *string
		ruleErr := false
		for {
			rulesOut, rErr := dnsClient.ListFirewallRules(ctx, &route53resolver.ListFirewallRulesInput{
				FirewallRuleGroupId: assoc.FirewallRuleGroupId,
				NextToken:           ruleToken,
			})
			if rErr != nil {
				ruleErr = true
				break
			}
			rules = append(rules, rulesOut.FirewallRules...)
			if rulesOut.NextToken == nil || *rulesOut.NextToken == "" {
				break
			}
			ruleToken = rulesOut.NextToken
		}
		if ruleErr {
			continue
		}

		sort.Slice(rules, func(i, j int) bool {
			return aws.ToInt32(rules[i].Priority) < aws.ToInt32(rules[j].Priority)
		})
		for _, rule := range rules {
			if rule.Action != r53types.ActionBlock {
				// Any ALLOW or ALERT rule evaluated BEFORE our catch-all BLOCK creates a DNS egress hole.
				precedingBypass = fmt.Sprintf("higher-priority %s rule (priority=%d) precedes wildcard BLOCK", rule.Action, aws.ToInt32(rule.Priority))
				break
			}
			// A rule restricted to a single DNS query type (e.g. Qtype="AAAA") leaves A/TXT/CNAME queries unblocked.
			if aws.ToString(rule.Qtype) != "" {
				continue
			}
			if rule.BlockResponse != r53types.BlockResponseNxdomain || rule.FirewallDomainListId == nil {
				continue
			}
			var domToken *string
			for {
				domOut, dErr := dnsClient.ListFirewallDomains(ctx, &route53resolver.ListFirewallDomainsInput{
					FirewallDomainListId: rule.FirewallDomainListId,
					NextToken:            domToken,
				})
				if dErr != nil {
					break
				}
				for _, dom := range domOut.Domains {
					trimmed := strings.TrimSpace(dom)
					if trimmed == "*" || trimmed == "*." {
						wildcardBlocked = true
						break
					}
				}
				if wildcardBlocked || domOut.NextToken == nil || *domOut.NextToken == "" {
					break
				}
				domToken = domOut.NextToken
			}
			if wildcardBlocked {
				break
			}
		}
		if precedingBypass != "" || wildcardBlocked {
			break
		}
	}
	dnsDetail := fmt.Sprintf("active top-priority wildcard '*' BLOCK (NXDOMAIN) rule=%v", wildcardBlocked)
	if precedingBypass != "" {
		wildcardBlocked = false
		dnsDetail = precedingBypass
	}
	record("dns_firewall_wildcard_block", wildcardBlocked, dnsDetail)

	if len(failures) > 0 {
		return results, fmt.Errorf("rehearsal VPC isolation drift detected (%d failure(s)): %s", len(failures), strings.Join(failures, " | "))
	}
	return results, nil
}
