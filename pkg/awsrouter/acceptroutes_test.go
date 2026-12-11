package awsrouter

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The route tables and routers the accepted routes' lookups answer with.
const (
	rtbA = "rtb-0123456789abcdef0"
	rtbB = "rtb-0123456789abcdef1"
)

func acceptingFleet() FleetArgs {
	a := exampleFleet()
	a.ExtraCIDRs = []string{"10.9.0.0/24"}
	a.AcceptRoutes = []string{"192.168.38.0/23"}

	return a
}

func acceptingMocks() *fleetMocks {
	return &fleetMocks{vpcRouteTables: []string{rtbB, rtbA}, routers: []string{"i-0b", "i-0a"}}
}

func TestAcceptRoutesAreHeldOutsideTheFleetsOwnSpace(t *testing.T) {
	for name, routes := range map[string][]string{
		"not a cidr":          {"banana"},
		"host bits set":       {"192.168.38.1/23"},
		"ipv6":                {"fd00::/64"},
		"the default route":   {"0.0.0.0/0"},
		"inside the VPC":      {"10.0.8.0/24"},
		"wider than the VPC":  {"10.0.0.0/8"},
		"inside an extra":     {"10.9.0.0/25"},
		"repeats a range":     {"192.168.38.0/23", "192.168.38.0/23"},
		"overlaps a range":    {"192.168.38.0/23", "192.168.39.0/24"},
		"one good, one local": {"192.168.38.0/23", "10.0.1.0/24"},
	} {
		t.Run(name, func(t *testing.T) {
			a := acceptingFleet()
			a.AcceptRoutes = routes
			require.Error(t, a.ValidateAcceptRoutes())

			_, err := runFleetMocks(t, a, acceptingMocks())
			require.Error(t, err, "DeployFleet refuses the fleet before anything is created")
		})
	}

	a := acceptingFleet()
	a.AcceptRoutes = []string{"192.168.38.0/23", "172.31.0.0/16"}
	require.NoError(t, a.ValidateAcceptRoutes())

	a.AcceptRoutes = nil
	require.NoError(t, a.ValidateAcceptRoutes(), "none is the default")
}

func TestAcceptRoutesPointEveryRouteTableAtARunningRouter(t *testing.T) {
	m, err := runFleetMocks(t, acceptingFleet(), acceptingMocks())
	require.NoError(t, err)

	assert.Equal(t, map[string]string{"tag:Environment": "example", "tag:ManagedBy": "pulumi"},
		filterPairs(t, m.filters["aws:ec2/getRouteTables:getRouteTables"]))
	assert.Equal(t, map[string]string{"tag:aws:autoscaling:groupName": "example-tailscale-acme", "vpc-id": "vpc-0123456789abcdef0"},
		filterPairs(t, m.filters["aws:ec2/getInstances:getInstances"]))

	for _, rt := range []string{rtbA, rtbB} {
		r, ok := m.res["aws:ec2/route:Route/tailscale-accepted-route-"+rt+"-192-168-38-0-23"]
		require.True(t, ok, "a route in %s", rt)
		assert.Equal(t, rt, r["routeTableId"].StringValue())
		assert.Equal(t, "192.168.38.0/23", r["destinationCidrBlock"].StringValue())
		assert.Equal(t, "eni-of-i-0a", r["networkInterfaceId"].StringValue(), "the lowest router ID, so a preview is stable")
	}

	policies := m.res["aws:iam/role:Role/tailscale-role"]["inlinePolicies"].ArrayValue()
	require.Len(t, policies, 4)
	last := policies[3].ObjectValue()
	assert.Equal(t, "accept-routes", last["name"].StringValue())

	var doc struct {
		Statement []struct {
			Sid       string
			Action    []string
			Resource  any
			Condition map[string]map[string]string
		}
	}
	require.NoError(t, json.Unmarshal([]byte(last["policy"].StringValue()), &doc))
	require.Len(t, doc.Statement, 3)

	assert.Equal(t, []string{"ec2:ModifyInstanceAttribute"}, doc.Statement[0].Action)
	assert.Equal(t, "arn:aws:ec2:eu-west-1:"+rsAccount+":instance/*", doc.Statement[0].Resource)
	assert.Equal(t, map[string]map[string]string{
		"StringEquals": {"ec2:ResourceTag/aws:autoscaling:groupName": "example-tailscale-acme"},
	}, doc.Statement[0].Condition)

	assert.Equal(t, []string{"ec2:ReplaceRoute"}, doc.Statement[1].Action)
	assert.Equal(t, []any{
		"arn:aws:ec2:eu-west-1:" + rsAccount + ":route-table/" + rtbA,
		"arn:aws:ec2:eu-west-1:" + rsAccount + ":route-table/" + rtbB,
	}, doc.Statement[1].Resource)

	assert.Equal(t, []string{"ec2:DescribeRouteTables"}, doc.Statement[2].Action)
	assert.Equal(t, "*", doc.Statement[2].Resource)

	for _, s := range doc.Statement {
		for _, a := range s.Action {
			assert.NotContains(t, []string{"ec2:CreateRoute", "ec2:DeleteRoute", "ec2:*"}, a)
		}
	}
}

func TestAcceptRoutesNeedARunningRouterAndRouteTables(t *testing.T) {
	m := acceptingMocks()
	m.routers = nil
	_, err := runFleetMocks(t, acceptingFleet(), m)
	require.ErrorContains(t, err, "deploy the fleet without AcceptRoutes first")

	m = acceptingMocks()
	m.vpcRouteTables = nil
	_, err = runFleetMocks(t, acceptingFleet(), m)
	require.ErrorContains(t, err, "no route tables found")
}

func TestAFleetWithoutAcceptRoutesLooksNothingUp(t *testing.T) {
	m, err := runFleet(t, exampleFleet())
	require.NoError(t, err)

	assert.NotContains(t, m.filters, "aws:ec2/getRouteTables:getRouteTables")
	assert.NotContains(t, m.filters, "aws:ec2/getInstances:getInstances")

	for name := range m.res {
		assert.NotContains(t, name, "aws:ec2/route:Route")
	}

	assert.Len(t, m.res["aws:iam/role:Role/tailscale-role"]["inlinePolicies"].ArrayValue(), 3)
}

func TestAcceptRoutesReachTheUserData(t *testing.T) {
	c := acceptingFleet().InstanceConfig(pulumi.ID("vpc").ToIDOutput(), nil)
	c.RouteTableIDs = []string{rtbA, rtbB}

	data := buildTailscaleUserData(c)
	assert.Contains(t, data, `      ACCEPT_ROUTES="192.168.38.0/23"`+"\n")
	assert.Contains(t, data, `      ROUTE_TABLE_IDS="`+rtbA+","+rtbB+`"`+"\n")
	assert.Contains(t, data, `      LOCAL_CIDRS="10.0.0.0/16,10.9.0.0/24"`+"\n")

	assert.NotContains(t, buildTailscaleUserData(exampleConfig()), "ACCEPT_ROUTES")
}

func TestAcceptRoutesConfigIsChecked(t *testing.T) {
	c := exampleConfig()
	c.AcceptRoutes = []string{"192.168.38.0/23"}
	require.ErrorContains(t, c.validateAcceptRoutes(), "need RouteTableIDs")

	c.RouteTableIDs = []string{"rtb-*"}
	require.ErrorContains(t, c.validateAcceptRoutes(), "not a route table ID")

	c.RouteTableIDs = []string{rtbA}
	require.NoError(t, c.validateAcceptRoutes())

	c.AcceptRoutes = nil
	require.ErrorContains(t, c.validateAcceptRoutes(), "without AcceptRoutes")
}

// acceptEnv is router.env for a router with accepted routes.
const acceptEnv = baseEnv + `ACCEPT_ROUTES="192.168.38.0/23,172.31.0.0/16"
ROUTE_TABLE_IDS="` + rtbA + `,` + rtbB + `"
LOCAL_CIDRS="10.0.0.0/16,10.9.0.0/24"
`

func TestRouterSetupAcceptRoutes(t *testing.T) {
	root, _ := routerSetupHarness(t, acceptEnv, nil, noopSystemFuncs)

	calls := mustRead(t, filepath.Join(root, "calls.log"))

	policy := "fw --permanent --policy=vpc-to-tailnet "
	nat := "fw --permanent --policy=vpc-to-tailnet-nat "
	want := []string{
		"fw --permanent --info-policy=vpc-to-tailnet",
		policy + "--add-ingress-zone=public",
		policy + "--add-egress-zone=trusted",
		"fw --permanent --info-policy=vpc-to-tailnet-nat",
		nat + "--add-ingress-zone=ANY",
		nat + "--add-egress-zone=trusted",
	}

	for _, src := range []string{"10.0.0.0/16", "10.9.0.0/24"} {
		for _, dst := range []string{"192.168.38.0/23", "172.31.0.0/16"} {
			rule := "rule family=ipv4 source address=" + src + " destination address=" + dst
			want = append(want, policy+"--add-rich-rule="+rule+" accept", nat+"--add-rich-rule="+rule+" masquerade")
		}
	}

	want = append(want, "fw --reload", "svc_enable_now tailscale-vpc-routes.timer")
	assertOrder(t, calls, want...)
	assert.Equal(t, 8, strings.Count(calls, "--add-rich-rule="), "a rule pair per source and range, nothing more")
	// firewalld refuses masquerade in a policy whose ingress zone has
	// interfaces, and the public zone holds the primary interface.
	assert.NotContains(t, calls, policy+"--add-rich-rule=rule family=ipv4 source address=10.0.0.0/16 destination address=192.168.38.0/23 masquerade")
	assert.NotContains(t, calls, nat+"--add-ingress-zone=public")

	timer := mustRead(t, filepath.Join(root, "etc/systemd/system/tailscale-vpc-routes.timer"))
	assert.Contains(t, timer, "OnUnitActiveSec=1min")
	assert.Contains(t, mustRead(t, filepath.Join(root, "etc/systemd/system/tailscale-vpc-routes.service")),
		"ExecStart=/usr/local/sbin/tailscale-vpc-routes.sh repair")

	script := filepath.Join(root, "usr/local/sbin/tailscale-vpc-routes.sh")
	body := mustRead(t, script)
	assert.Contains(t, body, "for rt in "+rtbA+" "+rtbB+"; do")
	assert.Contains(t, body, "for cidr in 192.168.38.0/23 172.31.0.0/16; do")
	assert.Contains(t, body, "for cidr in 10.0.0.0/16 10.9.0.0/24; do")
	assert.Contains(t, body, "--region eu-west-1")

	out, err := exec.Command("bash", "-n", script).CombinedOutput()
	require.NoError(t, err, string(out))

	join := mustRead(t, filepath.Join(root, "usr/local/sbin/tailscale-join.sh"))
	assert.Contains(t, join, "--advertise-routes=10.0.0.0/16 --accept-dns=false --accept-routes 2>&1")
}

// A firewalld without the policy gets it created; one that has it (a second
// run) keeps it.
func TestRouterSetupAcceptRoutesCreatesThePolicyOnce(t *testing.T) {
	root, _ := routerSetupHarness(t, acceptEnv, nil, noopSystemFuncs+`
fw() { echo "fw $*" >> "$ROOT/calls.log"; case "$*" in *--info-policy=*) return 1 ;; esac; }
`)
	assertOrder(t, mustRead(t, filepath.Join(root, "calls.log")),
		"fw --permanent --info-policy=vpc-to-tailnet",
		"fw --permanent --new-policy=vpc-to-tailnet",
		"fw --permanent --policy=vpc-to-tailnet --add-ingress-zone=public",
		"fw --permanent --info-policy=vpc-to-tailnet-nat",
		"fw --permanent --new-policy=vpc-to-tailnet-nat",
		"fw --permanent --policy=vpc-to-tailnet-nat --add-ingress-zone=ANY")

	root, _ = routerSetupHarness(t, acceptEnv, nil, noopSystemFuncs)
	assert.NotContains(t, mustRead(t, filepath.Join(root, "calls.log")), "--new-policy")
}

// A rule firewalld refuses stops the setup and removes the join script, so
// the router never completes its lifecycle action and is abandoned, instead
// of going into service forwarding the VPC's traffic unmasqueraded.
func TestRouterSetupAcceptRoutesStopsWhenFirewalldRefuses(t *testing.T) {
	root := t.TempDir()
	scriptPath := filepath.Join(t.TempDir(), "router-setup.sh")
	require.NoError(t, os.WriteFile(scriptPath, []byte(routerSetupScript), 0o755))

	confDir := filepath.Join(root, "etc", "tailscale-router")
	require.NoError(t, os.MkdirAll(confDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(confDir, "router.env"), []byte(acceptEnv), 0o600))

	harness := "set -uo pipefail\n" +
		"ROUTER_SETUP_SOURCE_ONLY=1\n" +
		"source " + shellQuote(scriptPath) + "\n" +
		noopSystemFuncs + `
fw() { echo "fw $*" >> "$ROOT/calls.log"; case "$*" in *" masquerade"*) return 1 ;; esac; }
` + "\nmain\n"

	cmd := exec.Command("bash", "-c", harness)
	cmd.Env = append(os.Environ(), "ROUTER_SETUP_ROOT="+root)

	out, err := cmd.CombinedOutput()
	require.Error(t, err, "the setup must fail:\n%s", string(out))
	assert.Contains(t, string(out), "firewalld refused a rule")
	assert.NotContains(t, string(out), "router-setup: done")
	mustNotExist(t, filepath.Join(root, "usr/local/sbin/tailscale-join.sh"))
	assert.NotContains(t, mustRead(t, filepath.Join(root, "calls.log")), "fw --reload")
}

func TestRouterSetupWithoutAcceptRoutesWritesNoneOfIt(t *testing.T) {
	root, _ := routerSetupHarness(t, baseEnv, nil, noopSystemFuncs)

	mustNotExist(t, filepath.Join(root, "usr/local/sbin/tailscale-vpc-routes.sh"))
	mustNotExist(t, filepath.Join(root, "etc/systemd/system/tailscale-vpc-routes.timer"))

	calls := mustRead(t, filepath.Join(root, "calls.log"))
	assert.NotContains(t, calls, "policy")
	assert.NotContains(t, calls, "tailscale-vpc-routes")
	assert.NotContains(t, mustRead(t, filepath.Join(root, "usr/local/sbin/tailscale-join.sh")), "--accept-routes")
}

// joinRouteAllStub is joinTailscaleStub with RouteAll on in the preferences.
var joinRouteAllStub = strings.Replace(joinTailscaleStub, `"AdvertiseRoutes":`, `"RouteAll":true,"AdvertiseRoutes":`, 1)

const joinUpAccept = joinUp + " --accept-routes"

func TestJoinScriptTakesTheRoutesBeforeCompletingHook(t *testing.T) {
	out, calls, ok := runJoin(t, joinRun{env: acceptEnv, tailscale: joinRouteAllStub, routes: "exit 0"})
	require.True(t, ok, out)
	assertOrder(t, calls, joinUpAccept, "tailscale debug prefs", "routes takeover", joinContinue)
}

func TestJoinScriptAbandonsWhenTheRoutesCannotBeTaken(t *testing.T) {
	out, calls, ok := runJoin(t, joinRun{env: acceptEnv, tailscale: joinRouteAllStub, routes: "exit 1"})
	require.False(t, ok, out)
	assert.Contains(t, calls, "routes takeover")
	assert.Contains(t, calls, joinAbandon)
	assert.NotContains(t, calls, joinContinue)
}

func TestJoinScriptWaitsForRouteAll(t *testing.T) {
	out, calls, ok := runJoin(t, joinRun{env: acceptEnv, routes: "exit 0"})
	require.False(t, ok, out)
	assert.NotContains(t, calls, "routes takeover", "a node that does not accept routes is not ready")
	assert.Contains(t, calls, joinAbandon)
}

// ── tailscale-vpc-routes.sh, run for real against stubs ────────────────

type vpcRoutesRun struct {
	mode string
	// state is the instance's target lifecycle state.
	state string
	// ready: the takeover succeeded this boot.
	ready bool
	// aws is the stub aws's body; empty exits 0 for everything.
	aws string
	// nft is the stub nft's body; empty: the clamp table exists and a
	// script on stdin is appended to the calls log.
	nft string
	// noMTU: tailscale0 has no MTU to read.
	noMTU bool
}

func runVPCRoutes(t *testing.T, r vpcRoutesRun) (output, calls string, ok bool, readyAfter bool) {
	t.Helper()

	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}

	root, _ := routerSetupHarness(t, acceptEnv, nil, noopSystemFuncs)
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "bin")
	require.NoError(t, os.MkdirAll(bin, 0o755))

	log := filepath.Join(tmp, "calls")
	stub := func(name, body string) {
		require.NoError(t, os.WriteFile(filepath.Join(bin, name),
			[]byte("#!/bin/bash\necho \""+name+" $*\" >> "+shellQuote(log)+"\n"+body+"\n"), 0o755))
	}

	stub("curl", `case "$*" in
  *api/token*) echo token ;;
  *meta-data/instance-id) echo i-self ;;
  *meta-data/mac) echo 0a:00:00:00:00:01 ;;
  *interface-id) echo eni-self ;;
  *target-lifecycle-state) echo `+r.state+` ;;
  *) exit 22 ;;
esac`)
	stub("ip", `[ "$1 $2 $3" = "-4 route show" ] && echo "default via 10.0.0.1 dev ens5 proto dhcp"; exit 0`)

	aws := r.aws
	if aws == "" {
		aws = "exit 0"
	}

	stub("aws", aws)

	nft := r.nft
	if nft == "" {
		nft = `[ "$1" = list ] && exit 0; cat >> ` + shellQuote(log)
	}

	stub("nft", nft)

	mtu := filepath.Join(tmp, "mtu")
	if !r.noMTU {
		require.NoError(t, os.WriteFile(mtu, []byte("1280\n"), 0o644))
	}

	ready := filepath.Join(tmp, "ready")
	if r.ready {
		require.NoError(t, os.WriteFile(ready, nil, 0o644))
	}

	body := mustRead(t, filepath.Join(root, "usr/local/sbin/tailscale-vpc-routes.sh"))
	require.Contains(t, body, "READY=/run/tailscale-vpc-routes.ready")
	body = strings.ReplaceAll(body, "READY=/run/tailscale-vpc-routes.ready", "READY="+shellQuote(ready))
	require.Contains(t, body, "MTU_FILE=/sys/class/net/tailscale0/mtu")
	body = strings.ReplaceAll(body, "MTU_FILE=/sys/class/net/tailscale0/mtu", "MTU_FILE="+shellQuote(mtu))

	script := filepath.Join(tmp, "tailscale-vpc-routes.sh")
	require.NoError(t, os.WriteFile(script, []byte(body), 0o755))

	cmd := exec.Command("bash", script, r.mode)
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()

	_, statErr := os.Stat(ready)

	logged, _ := os.ReadFile(log) //nolint:errcheck // absent when nothing ran

	return string(out), string(logged), err == nil, statErr == nil
}

func replaceRoute(rt, cidr string) string {
	return "aws ec2 replace-route --route-table-id " + rt + " --destination-cidr-block " + cidr +
		" --network-interface-id eni-self --region eu-west-1"
}

func TestVPCRoutesTakeoverPointsEveryRouteHere(t *testing.T) {
	out, calls, ok, ready := runVPCRoutes(t, vpcRoutesRun{mode: "takeover", state: "InService"})
	require.True(t, ok, out)
	assert.True(t, ready)
	assertOrder(t, calls,
		"aws ec2 modify-instance-attribute --instance-id i-self --no-source-dest-check --region eu-west-1",
		"ip route replace 10.0.0.0/16 via 10.0.0.1 dev ens5",
		"ip route replace 10.9.0.0/24 via 10.0.0.1 dev ens5",
		"nft -f -",
		replaceRoute(rtbA, "192.168.38.0/23"),
		replaceRoute(rtbA, "172.31.0.0/16"),
		replaceRoute(rtbB, "192.168.38.0/23"),
		replaceRoute(rtbB, "172.31.0.0/16"),
	)
	assert.NotContains(t, out, "token", "the metadata token is never printed")
}

// The takeover clamps the MSS of TCP to and from the accepted ranges, both
// ways, to tailscale0's MTU less 40, in one transaction that replaces the
// table whole.
func TestVPCRoutesTakeoverClampsTheMSS(t *testing.T) {
	out, calls, ok, _ := runVPCRoutes(t, vpcRoutesRun{mode: "takeover", state: "InService"})
	require.True(t, ok, out)
	assertOrder(t, calls,
		"table inet tailscale-vpc-mss\ndelete table inet tailscale-vpc-mss\ntable inet tailscale-vpc-mss {",
		"type filter hook forward priority mangle; policy accept;",
		`oifname "tailscale0" ip daddr { 192.168.38.0/23,172.31.0.0/16 } tcp flags syn / syn,rst `+
			`tcp option maxseg size > 1240 tcp option maxseg size set 1240`,
		`iifname "tailscale0" ip saddr { 192.168.38.0/23,172.31.0.0/16 } tcp flags syn / syn,rst `+
			`tcp option maxseg size > 1240 tcp option maxseg size set 1240`,
	)
}

// A router that cannot clamp takes no route: its connections would hang.
func TestVPCRoutesTakeoverWithoutTheClampTakesNoRoute(t *testing.T) {
	for name, r := range map[string]vpcRoutesRun{
		"nft refuses":    {mode: "takeover", state: "InService", nft: "exit 1"},
		"no MTU to read": {mode: "takeover", state: "InService", noMTU: true},
	} {
		t.Run(name, func(t *testing.T) {
			out, calls, ok, ready := runVPCRoutes(t, r)
			require.False(t, ok, out)
			assert.False(t, ready)
			assert.Contains(t, out, "could not clamp the MSS")
			assert.NotContains(t, calls, "replace-route")
		})
	}
}

// The repair puts the clamp back when its table is gone, and leaves it be
// otherwise.
func TestVPCRoutesRepairPutsTheClampBack(t *testing.T) {
	gone := `[ "$1" = list ] && exit 1; cat >> "$(dirname "$0")/../calls"`
	noTables := `[ "$2" = describe-route-tables ] && echo '{"RouteTables":[]}'; exit 0`

	out, calls, ok, _ := runVPCRoutes(t, vpcRoutesRun{mode: "repair", state: "InService", ready: true, nft: gone, aws: noTables})
	require.True(t, ok, out)
	assert.Contains(t, out, "the MSS clamp was gone; put back")
	assert.Contains(t, calls, "table inet tailscale-vpc-mss {")

	out, calls, ok, _ = runVPCRoutes(t, vpcRoutesRun{mode: "repair", state: "InService", ready: true, aws: noTables})
	require.True(t, ok, out)
	assert.Contains(t, calls, "nft list table inet tailscale-vpc-mss")
	assert.NotContains(t, calls, "nft -f -")
}

// A router entering the warm pool turns its check off but leaves the routes
// to the routers in service: it is about to stop.
func TestVPCRoutesTakeoverLeavesTheRoutesWhenEnteringTheWarmPool(t *testing.T) {
	out, calls, ok, ready := runVPCRoutes(t, vpcRoutesRun{mode: "takeover", state: "Warmed:Stopped"})
	require.True(t, ok, out)
	assert.False(t, ready)
	assert.Contains(t, calls, "modify-instance-attribute")
	assert.NotContains(t, calls, "replace-route")
}

func TestVPCRoutesTakeoverFailsClosed(t *testing.T) {
	for name, aws := range map[string]string{
		"the check stays on":  `[ "$2" = modify-instance-attribute ] && exit 1; exit 0`,
		"a route is refused":  `[ "$2" = replace-route ] && exit 1; exit 0`,
		"no route to replace": `[ "$2" = replace-route ] && [ "$4" = ` + rtbB + ` ] && exit 254; exit 0`,
	} {
		t.Run(name, func(t *testing.T) {
			out, _, ok, ready := runVPCRoutes(t, vpcRoutesRun{mode: "takeover", state: "InService", aws: aws})
			require.False(t, ok, out)
			assert.False(t, ready)
		})
	}
}

func TestVPCRoutesRepairReplacesBlackholesOnly(t *testing.T) {
	tables := `{"RouteTables":[
  {"RouteTableId":"` + rtbA + `","Routes":[
    {"DestinationCidrBlock":"10.0.0.0/16","State":"active"},
    {"DestinationCidrBlock":"192.168.38.0/23","State":"blackhole"},
    {"DestinationCidrBlock":"172.31.0.0/16","State":"active"}]},
  {"RouteTableId":"` + rtbB + `","Routes":[
    {"DestinationCidrBlock":"0.0.0.0/0","State":"blackhole"},
    {"DestinationCidrBlock":"172.31.0.0/16","State":"blackhole"}]}]}`
	aws := `[ "$2" = describe-route-tables ] && cat <<'JSON'
` + tables + `
JSON
exit 0`

	out, calls, ok, _ := runVPCRoutes(t, vpcRoutesRun{mode: "repair", state: "InService", ready: true, aws: aws})
	require.True(t, ok, out)
	assert.Contains(t, calls, "aws ec2 describe-route-tables --route-table-ids "+rtbA+" "+rtbB+" --region eu-west-1")
	assert.Contains(t, calls, replaceRoute(rtbA, "192.168.38.0/23"))
	assert.Contains(t, calls, replaceRoute(rtbB, "172.31.0.0/16"))
	assert.Equal(t, 2, strings.Count(calls, "replace-route"), "an active route and a route the fleet does not own are left alone")
	assert.NotContains(t, calls, "modify-instance-attribute")
}

func TestVPCRoutesRepairWaitsForTheTakeover(t *testing.T) {
	for name, r := range map[string]vpcRoutesRun{
		"no takeover this boot": {mode: "repair", state: "InService"},
		"not in service":        {mode: "repair", state: "Warmed:Stopped", ready: true},
	} {
		t.Run(name, func(t *testing.T) {
			out, calls, ok, _ := runVPCRoutes(t, r)
			require.True(t, ok, out)
			assert.NotContains(t, calls, "aws ")
		})
	}
}

func TestAcceptRoutesAdmitTheFleetsOwnSpaceToTheRouter(t *testing.T) {
	plain := ingressRules(TailscaleInstanceConfig{})
	require.Len(t, plain, 1, "a fleet without accepted routes keeps the WireGuard rule alone")
	assert.Equal(t, "udp", plain[0].Protocol)

	cfg := TailscaleInstanceConfig{
		AcceptRoutes: []string{"192.168.38.0/23"},
		LocalCIDRs:   []string{"10.0.0.0/16", "10.9.0.0/24"},
	}
	rules := ingressRules(cfg)
	require.Len(t, rules, 2)
	assert.Equal(t, "-1", rules[1].Protocol)
	assert.Equal(t, []string{"10.0.0.0/16", "10.9.0.0/24"}, rules[1].CIDRs)
	assert.False(t, rules[1].World)

	name := ingressRuleName(func(s string) string { return "p-" + s })
	assert.Equal(t, "p-tailscale-sg-ingress-wireguard", name(0, 0), "the WireGuard rule keeps its name")
	assert.Equal(t, "p-tailscale-sg-ingress-accepted-routes", name(1, 0))
}
