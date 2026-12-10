package awsrouter

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/pulumi/pulumi-aws/sdk/v7/go/aws"
	"github.com/pulumi/pulumi-aws/sdk/v7/go/aws/ec2"
	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"

	"github.com/truvity/asg"
)

// A fleet with FleetArgs.AcceptRoutes carries traffic the other way as well:
// from the VPC to ranges other routers advertise on the tailnet. What it takes,
// all of it off unless AcceptRoutes is set:
//
//   - the routers run `tailscale up --accept-routes`, so tailscaled installs
//     the tailnet's routes for those ranges;
//   - each router turns off its own source/destination check: it forwards
//     packets that are neither from nor to its own address;
//   - firewalld masquerades what the VPC sends to the accepted ranges to the
//     router's tailnet address, so the far side needs no route back to the
//     VPC;
//   - every route table of the VPC (found by the network tags) gets one route
//     per accepted range, to a router. Pulumi creates each route pointing at a
//     router that runs at preview time and then ignores its target: a router
//     that goes into service points the routes at itself (ReplaceRoute), and
//     every router repairs a route left as a blackhole by a router that is
//     gone, once a minute.
//
// The router role gains one inline policy, accept-routes: ModifyInstanceAttribute
// on the fleet's own instances (by the Auto Scaling group tag), ReplaceRoute on
// exactly the route tables found, in the VPC, and DescribeRouteTables, which
// has no resource-level permissions.

// acceptRoutesPolicyName is the inline policy a fleet with AcceptRoutes adds
// to the router role.
const acceptRoutesPolicyName = "accept-routes"

// asgNameTag is the tag Auto Scaling puts on every instance it launches.
const asgNameTag = "aws:autoscaling:groupName"

// acceptRoutesNetwork is what DeployFleet looked up for a fleet with
// AcceptRoutes: the VPC, its route tables and the router the routes point at
// when Pulumi creates them.
type acceptRoutesNetwork struct {
	routeTables []string
	// eni is the primary network interface of that router: a route's
	// target.
	eni string
}

// ValidateAcceptRoutes refuses AcceptRoutes that are not canonical IPv4
// CIDRs, that overlap each other, or that overlap the address space the fleet
// owns (VPCCIDR, ExtraCIDRs): a range of the VPC's own sent to the tailnet
// would take the VPC's traffic away from it. Empty AcceptRoutes are valid,
// the default: the fleet accepts nothing.
func (a FleetArgs) ValidateAcceptRoutes() error {
	own := make([]netip.Prefix, 0, 1+len(a.ExtraCIDRs))

	for _, r := range append([]string{a.VPCCIDR}, a.ExtraCIDRs...) {
		p, err := netip.ParsePrefix(r)
		if err != nil {
			return fmt.Errorf("awsrouter: route %q is not a CIDR: %w", r, err)
		}

		own = append(own, p)
	}

	accepted := make([]netip.Prefix, 0, len(a.AcceptRoutes))

	for _, r := range a.AcceptRoutes {
		p, err := netip.ParsePrefix(r)
		if err != nil {
			return fmt.Errorf("awsrouter: accepted route %q is not a CIDR: %w", r, err)
		}

		if !p.Addr().Is4() || p.Masked() != p {
			return fmt.Errorf("awsrouter: accepted route %q is not an IPv4 network address", r)
		}

		if p.Bits() == 0 {
			return fmt.Errorf("awsrouter: accepted route %q is the default route", r)
		}

		for i, o := range own {
			if o.Overlaps(p) {
				return fmt.Errorf("awsrouter: accepted route %q overlaps the fleet's own %q", r, own[i])
			}
		}

		for i, o := range accepted {
			if o.Overlaps(p) {
				return fmt.Errorf("awsrouter: accepted route %q overlaps %q", r, a.AcceptRoutes[i])
			}
		}

		accepted = append(accepted, p)
	}

	return nil
}

// localCIDRs are the fleet's own address space, VPCCIDR then ExtraCIDRs: the
// sources a router masquerades toward the accepted ranges, and the ranges it
// keeps on the VPC whatever the tailnet advertises.
func (a FleetArgs) localCIDRs() []string {
	return append([]string{a.VPCCIDR}, a.ExtraCIDRs...)
}

// lookupAcceptRoutesNetwork finds the VPC's route tables, by the network
// tags, and a router of the fleet that runs now, for the routes' first
// target. A fleet that runs no router yet is refused: deploy it without
// AcceptRoutes first, then turn them on.
func lookupAcceptRoutesNetwork(ctx *pulumi.Context, provider *aws.Provider, args FleetArgs, tags NetworkTags, vpcID string) (*acceptRoutesNetwork, error) {
	tables, err := ec2.GetRouteTables(ctx, &ec2.GetRouteTablesArgs{
		VpcId: pulumi.StringRef(vpcID),
		Filters: []ec2.GetRouteTablesFilter{
			{Name: "tag:" + tags.EnvironmentKey, Values: []string{args.Environment}},
			{Name: "tag:" + tags.ManagedByKey, Values: []string{tags.ManagedByValue}},
		},
	}, pulumi.Provider(provider))
	if err != nil {
		return nil, fmt.Errorf("lookup the route tables of %s: %w", args.Environment, err)
	}

	if len(tables.Ids) == 0 {
		return nil, fmt.Errorf("no route tables found for %s: accepted routes need the VPC's route tables", args.Environment)
	}

	group := InstanceRoleName(args.Environment, args.Tailnet)

	routers, err := ec2.GetInstances(ctx, &ec2.GetInstancesArgs{
		InstanceStateNames: []string{"running"},
		Filters: []ec2.GetInstancesFilter{
			{Name: "tag:" + asgNameTag, Values: []string{group}},
			{Name: "vpc-id", Values: []string{vpcID}},
		},
	}, pulumi.Provider(provider))
	if err != nil {
		return nil, fmt.Errorf("lookup the routers of %s: %w", group, err)
	}

	if len(routers.Ids) == 0 {
		return nil, fmt.Errorf("no router of %s runs: deploy the fleet without AcceptRoutes first, then turn them on", group)
	}

	id := slices.Min(routers.Ids)

	router, err := ec2.LookupInstance(ctx, &ec2.LookupInstanceArgs{InstanceId: pulumi.StringRef(id)}, pulumi.Provider(provider))
	if err != nil {
		return nil, fmt.Errorf("lookup router %s: %w", id, err)
	}

	if router.NetworkInterfaceId == "" {
		return nil, fmt.Errorf("router %s has no primary network interface", id)
	}

	return &acceptRoutesNetwork{
		routeTables: slices.Sorted(slices.Values(tables.Ids)),
		eni:         router.NetworkInterfaceId,
	}, nil
}

// createAcceptedRoutes creates one route per route table and accepted range,
// to the network interface of the router found at preview. Its target is the routers' from then on:
// Pulumi ignores a change of it, and deleting the fleet's AcceptRoutes
// deletes the routes.
func createAcceptedRoutes(ctx *pulumi.Context, provider *aws.Provider, cfg TailscaleInstanceConfig, net *acceptRoutesNetwork) error {
	for _, rt := range net.routeTables {
		for _, cidr := range cfg.AcceptRoutes {
			name := cfg.resourceName("tailscale-accepted-route-" + rt + "-" + strings.NewReplacer(".", "-", "/", "-").Replace(cidr))

			if _, err := ec2.NewRoute(ctx, name, &ec2.RouteArgs{
				RouteTableId:         pulumi.String(rt),
				DestinationCidrBlock: pulumi.String(cidr),
				NetworkInterfaceId:   pulumi.String(net.eni),
			}, pulumi.Provider(provider), pulumi.IgnoreChanges([]string{"networkInterfaceId"})); err != nil {
				return fmt.Errorf("create the route to %s in %s: %w", cidr, rt, err)
			}
		}
	}

	return nil
}

// validateAcceptRoutes refuses AcceptRoutes without the route tables the
// routers re-point, and route tables without AcceptRoutes.
func (c TailscaleInstanceConfig) validateAcceptRoutes() error {
	if len(c.AcceptRoutes) > 0 && len(c.RouteTableIDs) == 0 {
		return fmt.Errorf("awsrouter: AcceptRoutes need RouteTableIDs")
	}

	if len(c.AcceptRoutes) == 0 && len(c.RouteTableIDs) > 0 {
		return fmt.Errorf("awsrouter: RouteTableIDs without AcceptRoutes")
	}

	for _, id := range c.RouteTableIDs {
		if !routeTableIDPattern.MatchString(id) {
			return fmt.Errorf("awsrouter: route table %q is not a route table ID", id)
		}
	}

	return nil
}

// acceptRoutesPolicy is the router role's accept-routes inline policy, or
// nil for a fleet without AcceptRoutes.
func acceptRoutesPolicy(config TailscaleInstanceConfig, accountID string) (*asg.InlinePolicy, error) {
	if len(config.AcceptRoutes) == 0 {
		return nil, nil
	}

	tables := make([]string, len(config.RouteTableIDs))
	for i, id := range config.RouteTableIDs {
		tables[i] = fmt.Sprintf("arn:aws:ec2:%s:%s:route-table/%s", config.Region, accountID, id)
	}

	b, err := json.Marshal(map[string]any{
		iamKeyVersion: iamVersion,
		iamStatement: []map[string]any{
			{
				// Its own source/destination check: the fleet's instances
				// alone. Only the instance resource is granted, so a change of
				// security groups, which needs the security group resource too,
				// is refused.
				"Sid":       "SourceDestCheck",
				iamEffect:   iamAllow,
				iamAction:   []string{"ec2:ModifyInstanceAttribute"},
				iamResource: fmt.Sprintf("arn:aws:ec2:%s:%s:instance/*", config.Region, accountID),
				"Condition": map[string]any{
					"StringEquals": map[string]any{"ec2:ResourceTag/" + asgNameTag: config.baseName()},
				},
			},
			{
				// The routes to the accepted ranges, in the VPC's route
				// tables alone. EC2 has no condition key for a route's
				// destination.
				"Sid":       "ReplaceAcceptedRoutes",
				iamEffect:   iamAllow,
				iamAction:   []string{"ec2:ReplaceRoute"},
				iamResource: tables,
			},
			{
				// Which route is a blackhole: no resource-level permissions.
				"Sid":       "ReadRouteTables",
				iamEffect:   iamAllow,
				iamAction:   []string{"ec2:DescribeRouteTables"},
				iamResource: "*",
			},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("marshal the accept-routes policy: %w", err)
	}

	policy := string(b)

	return &asg.InlinePolicy{
		Name:   acceptRoutesPolicyName,
		Policy: func(asg.PolicyContext) (string, error) { return policy, nil },
	}, nil
}
