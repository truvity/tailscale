# Changelog

What changed for a consumer, per version, newest first. A version with no
heading here is a patch cut automatically for dependency bumps alone; its
GitHub Release lists them. The chart and the Go module are released
together at every version.

## v1.40.0

- **`charts/tailscaled`: the image can be pinned by digest (additive).** `image.digest` renders `repository:tag@digest`. Unset, the render is unchanged. A set digest decides what runs, so change it together with the tag. See `docs/reference.md`.
- **`charts/tailscaled`: two routers fit in one namespace (additive).** `nameOverride` replaces `tailscaled` as the name of the Deployment, its selector label and the ServiceAccount. `serviceAccount.name` now defaults to `null`, which means that same name; an empty string is still refused. Without `nameOverride` the render is unchanged. See `docs/reference.md`.

## v1.39.2

- **`charts/tailscaled`: a router pod that is stopped leaves the tailnet (fix).** A replaced pod stayed in the tailnet's device list, offline, until Tailscale removed it, and an alert on offline routers fired for it. `TS_STATE_DIR` is now empty, so `tailscaled` keeps its state in memory (`--state=mem:`), registers as an ephemeral node and logs out when it is stopped. A crashed or lost router runs nothing, so it is still listed offline. A container restarted in the same pod now joins as a new node instead of reusing its state. Upgrading rolls the pods; the pods replaced by that first rollout still run the old settings, so they are listed offline one last time. See `docs/safety.md`.

## v1.39.1

- Dependency updates.

## v1.39.0

- **`pkg/awsrouter`: a router's metrics are scraped, not pushed (breaking for `MetricsConfig`, which no one has turned on).** v1.38.0's push is removed: Grafana Alloy, the remote write URL, the token parameter, the `metrics-token` policy and the CA bundle. `MetricsConfig` now takes a pinned Prometheus node_exporter release and its sha256, a `Port` (9100 by default) and the `SourceCIDRs` that may scrape. With `Enabled: true`, `router-setup.sh` installs node_exporter, listening on the instance's private VPC address alone, and writes tailscaled's user metrics (`tailscale metrics write`) into its textfile directory every 30 seconds. The security group and the router's firewall admit the port from `SourceCIDRs` alone. The launch template tags each router with `Tailnet` and `TailscaleMetricsPort`, which a scraper's EC2 discovery reads. The router holds no credential, and the role gains nothing. Off (the default), the user data, tags, security group and role are unchanged. Turning it on changes the user data, so the next apply replaces the routers by instance refresh. Only `router-setup.sh` changes for a fleet without `Metrics`: a consumer bumps `RouterSetupVersion` to this release. See `docs/reference.md`, "MetricsConfig".

## v1.38.0

- **`pkg/awsrouter`: a router can push its own metrics (additive, off by default).** `TailscaleInstanceConfig.Metrics` and `FleetArgs.Metrics` take a `MetricsConfig`: a pinned Grafana Alloy release and its sha256, a Prometheus remote write URL, the SSM parameter holding the bearer token (and its KMS key alias), and an optional CA bundle. With `Enabled: true`, `router-setup.sh` installs Alloy, writes tailscaled's user metrics (`tailscale metrics write`) for Alloy's textfile collector every 30 seconds, reads the token from SSM at boot and hourly, and pushes those metrics and the host's own by remote write, labelled `tailnet`, `hostname`, `instance_id` and `availability_zone`. A failed download or checksum leaves the router as it would be without metrics. The role gains one inline policy, `metrics-token`: `ssm:GetParameter` on the token parameter and `kms:Decrypt` with its key. No port is opened. Off (the default), the user data and the role are unchanged. Turning it on changes the user data, so the next apply replaces the routers by instance refresh. A consumer also bumps `RouterSetupVersion` to this release. See `docs/reference.md`, "MetricsConfig".

## v1.37.1

- **`pkg/awsrouter`: a router that powers off leaves the tailnet (fix).** A router stopped into the warm pool after its launch pass, or terminated by a refresh or a scale-in, stayed in the tailnet's device list, offline and still advertising its routes, until Tailscale removed its ephemeral node, which it does only some time after the node goes offline. An alert on offline routers fired for each one, for as long as it was listed. `router-setup.sh` now installs `tailscale-leave.service`, ordered after `tailscaled` and the network so that it stops before them. As it stops, `tailscale-leave.sh` runs `tailscale logout` when the system is powering off or halting, and a logged-out ephemeral node is removed at once. A reboot keeps the node, so its address and name stay the same. A crash or a lost instance runs nothing, so such a router is still listed offline. The logout is bounded to 30 seconds and never fails the shutdown. The next start into service joins again, as every boot already does. Only `router-setup.sh` changes: a consumer bumps `RouterSetupVersion` to this release, and its next apply replaces the routers by instance refresh. See `docs/safety.md`.

## v1.37.0

- **`cmd/api-exporter`: each device's authorization and key expiry (additive).** Two series per device, with the same labels (`id`, `name`, `hostname`): `tailscale_devices_authorized` (1 when the device is authorized on the tailnet, 0 when it waits for an admin's approval) and `tailscale_devices_key_expiry_timestamp` (when its node key expires, in seconds since the epoch). The key expiry series is absent for a device whose key expiry is disabled and for one the API gives no expiry date; it is never 0. They let an alert fire on a router's key expiring, expired, or waiting for approval. The OAuth scopes are unchanged: `devices:core:read` and `devices:routes:read`. See `docs/reference.md`, "cmd/api-exporter".

## v1.36.0

- **`cmd/api-exporter`, an image that exports a tailnet's device state from the Tailscale API (new).** Each scrape lists the tailnet's devices with all fields and reports, per device (`id`, `name`, `hostname`): `tailscale_devices_online` (connected to the control plane, or seen within 5 minutes), `tailscale_devices_routes_advertised`, `tailscale_devices_routes_enabled` (advertised routes that are approved) and `tailscale_devices_last_seen_timestamp`; and `tailscale_api_exporter_up`, which is 0 and comes with no device series when the API call fails. The OAuth client needs `devices:core:read` and `devices:routes:read` and nothing else, and the exporter asks for no other scope. Credentials come from `TAILSCALE_OAUTH_CLIENT_ID` and `TAILSCALE_OAUTH_CLIENT_SECRET`; metrics on `:9250/metrics`, probes on `:9251`. The image is `ghcr.io/truvity/tailscale/api-exporter`, linux/amd64 and linux/arm64, distroless, signed. See `docs/reference.md`, "cmd/api-exporter".

## v1.35.2

- **`pkg/awsrouter`: TCP through a router with accepted routes no longer hangs after the handshake (fix).** A host behind the router is not on the tailnet, so it offers an MSS for its own link (1460 or more; 8961 on a VPC with jumbo frames). The other end then sent segments larger than `tailscale0`'s MTU of 1280; the router dropped them and answered with "fragmentation needed", which was never acted on, and the connection hung once a server had more than a small packet to send (a TLS server's certificate never arrived). tailscaled clamps the MSS only in its container image, not on a subnet router. `tailscale-vpc-routes.sh` now clamps the MSS of every SYN forwarded out of or into `tailscale0` to its MTU less 40, in an nftables table of its own, `tailscale-vpc-mss`, which a firewalld reload leaves alone. The takeover sets it before the router takes a route and fails, so the router is abandoned, when it cannot; the repair puts it back when the table is gone. Only `router-setup.sh` changes: a consumer that sets `AcceptRoutes` bumps `RouterSetupVersion` to this release.

## v1.35.1

- **`pkg/awsrouter`: a router with `AcceptRoutes` masquerades again (fix).** In v1.35.0 firewalld refused the masquerade rules (`'masquerade' cannot be used because ingress zone 'public' has assigned interfaces`), and `router-setup.sh` went on and reported done. The router forwarded the VPC's traffic into the tailnet with its original source, which the far router drops, as its peer's allowed IPs are the router's tailnet address only. The masquerade rules now live in a second policy, `vpc-to-tailnet-nat`, from `ANY` to `trusted`, with the same source and range match; `vpc-to-tailnet` keeps the accept rules. A rule firewalld refuses now stops the setup and removes the join script, so the router is abandoned at its launch hook and a refresh keeps the router it was replacing. Only `router-setup.sh` changes: a consumer that sets `AcceptRoutes` bumps `RouterSetupVersion` to this release; user data and resources are otherwise unchanged.
- Dependency updates: `golang.org/x/net` v0.64.0, past GO-2026-7051, with the `golang.org/x` modules it pulls (`crypto` v0.60.0, `sys`, `term`, `text`, `sync`, `tools`).

## v1.35.0

- **`pkg/awsrouter`: `FleetArgs.AcceptRoutes`, VPC routes to ranges other routers advertise on the tailnet (additive, off by default).** A fleet with it set lets the VPC reach those ranges through its routers. The routers run `tailscale up --accept-routes`, turn off their own source/destination check, and masquerade what the VPC sends to the ranges to their tailnet address (a firewalld policy `vpc-to-tailnet`, scoped to the VPC's CIDRs and the ranges), so the far side needs no route back. `DeployFleet` adds a route per range to every route table of the VPC, found by the network tags, pointing at a router that runs at preview; a fleet that runs no router is refused. From then on the routers own the target: a router going into service points the routes at itself before it completes its launch hook, and a timer repairs a route left as a blackhole every minute. The role gains a fourth inline policy, `accept-routes`: `ec2:ModifyInstanceAttribute` on the fleet's own instances, `ec2:ReplaceRoute` on those route tables, and `ec2:DescribeRouteTables`. The security group gains an inbound rule for every protocol from the fleet's own space, as a route table's traffic reaches the router as inbound. Each range is a canonical IPv4 CIDR outside the fleet's own space. A fleet that leaves it empty keeps its user data, role and resources byte for byte; `router-setup.sh` changes, so a consumer that sets it bumps `RouterSetupVersion` to this release. See `docs/reference.md`, "Accepted routes".

## v1.34.1

- **`pkg/awsrouter`: `DisableSSH`, a switch that turns SSH off on the routers altogether (additive; set on `FleetArgs` or `TailscaleInstanceConfig`).** A router with no login path set was never SSH-free: the security group has no port 22, but the image's sshd still runs and listens over the tailnet interface (firewalld's trusted zone), and the ec2-instance-connect package stays installed. With `DisableSSH`, `router-setup.sh` removes ec2-instance-connect, stops, disables and masks `sshd.service` and `sshd.socket`, and takes the ssh service out of the public firewalld zone. The input is refused together with `TrustedUserCAKeys`, `OPKSSH` or `HostCert`, which all log in to the daemon this removes. The user data gains one line, `SSH_OFF="true"`, only when the switch is set, so a fleet that leaves it unset keeps its launch template byte for byte. `router-setup.sh` changes, so a consumer that sets it bumps `RouterSetupVersion` to the release that carries it. The way into a router without SSH is to replace the instance.

## v1.34.0

- **`pkg/awsrouter`: `ImageConfig.ID` pins the routers' image, and `FleetArgs.Image` carries `ImageConfig` (additive).** Until now the lookup always took the newest standard AL2023 arm64 image on the kernel line. So any apply after Amazon published a new image rolled every router to it with an instance refresh, whatever the apply was for. With `ID` set (`ami-` and 8 or 17 hex digits), the lookup keeps the family filters and adds that one image ID. The image then changes only when the caller changes the ID, and an ID outside the family (another kernel line, a minimal or x86_64 image) matches nothing and fails at preview. `FleetArgs.Image` passes `Kernel` and `ID` to the fleet, which used to take the defaults only. Empty, the default, behaves as before.

## v1.33.1

- Dependency updates.

## v1.33.0

- **`pkg/mesh`: `Tailnet.HubAllowed`, an explicit opt-in for a non-primary tailnet to route the hub network (additive).** The hub stays primary-tailnet-only by default. With the flag set, a non-primary tailnet that lists the hub in `Networks` passes `Validate`; its ACL (for example `ExtraMemberCIDRGrants`) is then the only fence inside the hub's VPC. `Validate` refuses the flag on the primary tailnet and on a tailnet that does not list the hub.

## v1.32.0

- **`pkg/acl`: `Policy.ExtraMemberCIDRGrants`, every tailnet member to an address range on named ports (additive).** A fourth escape hatch beside `ExtraGrants`, `ExtraCIDRGrants` and `ExtraMemberGrants`, for the one shape none of them names: `autogroup:member` to a CIDR (a VPC's DNS resolver on 53, a load balancer's subnets on its listener ports). Each `MemberCIDRGrant` renders one rule, `autogroup:member` → `<cidr>:<ports>`, after the member grants, in the order given; it adds no tag owner and no route approval. `Validate` refuses a missing or non-canonical prefix, an IPv4-mapped prefix, a default route (`0.0.0.0/0`, `::/0`), an empty port list, `"*"`, and a malformed or repeated port. `Policy.Ceiling` bounds it like every other rule, and `mesh.Inputs.Policy` carries it through unchanged. Empty, the default, renders byte-identical output.

## v1.31.4

- Dependency updates.

## v1.31.3

- Dependency updates.

## v1.31.2

- Dependency updates.

## v1.31.1

- Dependency updates.

## v1.31.0

- **`pkg/acl`: `Ceiling`, a destination bound a tailnet can be held to (additive).** `acl.Ceiling` lists the destinations one tailnet may ever reach: each `Destination` is exactly one of a canonical prefix (`CIDR`) or a `Tag`, with a required port list (`*`, `443` or `8000-8100`). Three functions, standard library only, no change to `Build` or to any rendered output: `Validate` refuses a malformed ceiling (both or neither of `CIDR` and `Tag`, a prefix with host bits set, an empty or reversed port list, port 0 or above 65535, a repeated port, a prefix or tag listed twice); `CheckDst` takes a rendered destination (`10.0.0.0/16:*`, `tag:x:22,443`, `2001:db8::/32:443`) and refuses it unless the entries that contain it allow every port it names, failing closed on `autogroup:*`, `group:*`, host names, bare addresses and non-canonical prefixes; `Within` refuses a ceiling that reaches beyond another one, the check for a requested ceiling that must not exceed a registered one. A nil or empty ceiling admits nothing.
- **`pkg/acl`: `Policy.Ceiling` refuses a rendered destination outside it; `pkg/mesh` refuses before the provider is registered.** `Policy.Ceiling` (`*Ceiling`, default nil) bounds the destination of every rule `Build` renders: the VPC and in-cluster tiers, the router-tag rules and all three `Extra*Grants`. A destination outside it makes `Build` return an error that names every violation, one line each in rule order (`acl: rule 3 destination 10.99.0.0/16:* is outside the tailnet ceiling (nearest entry 10.65.0.0/16 ports *)`); nothing is rewritten, clipped or dropped, so a ceiling has to list what the model derives. `Policy.CheckCeiling()` runs the same check; `mesh.Inputs.Validate` calls it when a ceiling is set, so a violation fails before the Tailscale provider or any resource is registered. With `Ceiling` nil, the default, `Build` output and every `mesh` program are byte-identical to the previous release (`TestBuildWithoutCeilingIsByteIdentical`), and a ceiling that admits everything changes no output either.
- **`pkg/acl`: `Ceiling.Routes` bounds the auto-approved routes (optional, off by default).** A non-empty `Routes` list of canonical prefixes makes `Build` refuse any key of `autoApprovers.routes` that is not inside one of them, so the default route `0.0.0.0/0` or a peered range is refused unless it is listed; the violations follow the rule violations in the same error, sorted. `Ceiling.CheckRoute` is the same check on one route, `Validate` refuses a non-canonical or repeated entry, and `Within` refuses a ceiling whose routes are not inside the outer ceiling's (a ceiling with no routes is unbounded, so it is not within one that bounds them). Empty `Routes`, the default, leaves routes unchecked and output unchanged. A separate release from the destination ceiling, so a consumer can adopt one without the other.

## v1.30.1

- `github.com/klauspost/compress` v1.20.3, which fixes GO-2026-6865 (a panic decoding two-block frames).

## v1.30.0

- **A router fleet can run in subnets of its own.** `awsrouter.FleetArgs`
  gains `Subnets`, one `FleetSubnet` (zone and IPv4 CIDR) per zone. With it
  set, `DeployFleet` creates those subnets in the VPC, associates each with
  the route table the VPC's public subnets share (the same internet route
  and everything else the network routes publicly), and runs the routers in
  them alone. A router masquerades what it forwards into the VPC to its own
  address, so the fleet's traffic then comes from those CIDRs only: a network
  policy can admit one tailnet's routers without admitting another tailnet's,
  or anything else that lives in the public subnets. The subnets are tagged
  `Type=tailscale-router` (`RouterSubnetType`, under
  `NetworkTags.SubnetTypeKey`) and `Tailnet=<tailnet>`, never the public
  value, so a lookup of public subnets, this package's own or a load balancer
  controller's, does not find them. They assign no public address of their
  own (the launch template gives each router one), have no IPv6 block, and
  use the VPC's default network ACL. `FleetArgs.ValidateSubnets` refuses a
  CIDR that is not an IPv4 network address of /16 to /28 inside `VPCCIDR`,
  two overlapping subnets, and a zone named twice or not at all;
  `DeployFleet` also refuses public subnets that do not share one explicitly
  associated route table. A /28 holds 11 routers (AWS keeps five addresses of
  every subnet).
- **A change of a fleet's subnets replaces its routers, launch-first.** The
  router Auto Scaling group's instance refresh names one trigger,
  `vpc_zone_identifier`, on every fleet. A change of the group's subnets
  within the same zones is not an instance refresh by itself, so before this
  a fleet moved into other subnets could keep its routers, and its warm pool,
  where they were. Now the `pulumi up` that
  first sets `Subnets`, changes them or drops them updates the group in place
  and starts an instance refresh: with `MinHealthyPercentage` 100 and
  `MaxHealthyPercentage` 200, each new router joins the tailnet and completes
  its launch hook before an old one ends, and the warm pool is replaced after
  the routers in service. Connections open through an old router end with it,
  because the new router has another address. A fleet that drops `Subnets`
  deletes them in the same update, while the refresh is still emptying them:
  if the delete runs out of time, run the update again once the refresh is
  done. On a fleet that changes nothing else, the next preview shows one
  in-place update of the group (the trigger, provider-side only; nothing is
  refreshed). A fleet with `Subnets` previews, in addition, one subnet and one
  route table association created per zone, and the group's subnets in the
  same in-place update.

## v1.29.2

- **`pkg/acl` no longer renders a rule from a router tag to every tailnet
  member.** Each network router and each member Kubernetes router used to get
  `tag:<router>` → `autogroup:member:*`, described as return traffic.
  Tailscale's filter is stateful: the replies to a connection a member opens
  are allowed without a rule. The rules only let a router, or anyone holding a
  router's auth key, open connections to every member device. A rendered
  policy now has one rule fewer per network and one fewer per member cluster,
  and nothing else changes; the next apply of a tailnet's policy removes them.
  A consumer that relies on a router opening connections to member devices (a
  process on the router itself, or something translated to the router's
  tailnet address) adds that rule back itself, narrowed to the devices and
  ports it needs. Traffic from a VPC host that reaches the tailnet through a
  router without being translated keeps the host's own address, so the
  removed rule never matched it; such a flow needs the subnet CIDR as the
  source. A policy that grants nothing at all now renders `"acls": []` instead
  of `"acls": null`.

## v1.29.1

- Dependency updates.

## v1.29.0

- **The router role can no longer change its own source/destination check, and the join no longer tries.** The `ec2-source-dest-check` inline policy (`ec2:ModifyInstanceAttribute` and `ec2:DescribeInstances`, on every resource) is gone from the role, and `tailscale-join.sh` no longer calls `aws ec2 modify-instance-attribute --no-source-dest-check`. The role keeps three inline policies: the auth-key parameter, `kms:Decrypt` on the default SSM key, and completing its own launch lifecycle action. A router now keeps the check at EC2's default, on, and relies on the masquerading firewalld already sets up: traffic from the tailnet into the VPC leaves the router with the router's own address, so the check passes it. What that does not cover is a VPC-initiated flow toward a tailnet address that is routed to the router without being translated, and a peered CIDR (`ExtraCIDRs`) reached through the router, which a consumer must test itself. The next `pulumi up` removes the inline policy from the role in place. A running router keeps the check disabled until it is replaced; the routers a refresh launches have it on.

## v1.28.1

- **Fixed: a router that is stopped or terminated no longer spends ten minutes in its shutdown join pass.** The `cloud-final` drop-in runs `tailscale-join.sh` as `ExecStopPost` as well, which is how a failed `cloud-final` still joins. That stop also fires when Auto Scaling stops the instance into the warm pool or terminates it on scale-in. There the pass found `tailscaled` not running, tried to start it, and systemd refused ("Transaction for tailscaled.service/start is destructive"); it retried every 15 seconds until its 600-second budget ran out. Entering the warm pool took five to six minutes instead of seconds, and a scale-in sat in Terminating for about four and a half. The lifecycle action was already completed, so the late ABANDON changed nothing else. The script now exits 0 at once when `systemctl is-system-running` reports `stopping`, which is true exactly while the shutdown target is active or queued; a failed `cloud-final` on a running system still joins. The `ExecStopPost` line stays, and the resume path is untouched: a warm-pool instance that starts joins through `ExecStartPost` and the `tailscale-join` unit. Consumers set `RouterSetupVersion` to this release (or later) to use it; the user data, and so the launch template, changes with the script.

## v1.28.0

What the router fleet does when it restarts, and what it no longer creates. Rolling it replaces every router once: the join script is part of the user data, so the launch template gets a new version.

- **A refresh never leaves a VPC without a router.** The group's instance refresh keeps 100% healthy and may run up to 200% (`MinHealthyPercentage` 100, `MaxHealthyPercentage` 200) for every fleet, where it kept 0% for one router and 50% for more. The replacement launches first, and the old router ends only when the replacement is InService: it has joined the tailnet and completed the launch hook. The warm-up stays 300 seconds. Room for the extra instance: `Max` is now at least `Desired + 1` (it already defaulted to that); a fleet that set `Max` equal to `Desired` gets `Desired + 1`, and a warm pool, which is capped at `Max`, holds one more stopped instance.
- **The `launch_template` refresh trigger is dropped.** Auto Scaling refreshes on every launch template version anyway, so naming it changed nothing and Pulumi warned about it on every run. The group's `instanceRefresh.triggers` goes away in one in-place update; no refresh starts from that alone.
- **Fixed: a router that starts out of the warm pool joins the tailnet again.** `tailscale-join.sh` took a shortcut on an instance that had joined once: it completed the lifecycle action without `tailscale up`. A warm-pool instance that sat stopped for weeks has lost its ephemeral tailnet node, so it went into service and routed nothing. Every boot that ends by completing the hook now makes sure `tailscaled` runs, runs `tailscale up` with the auth key from the parameter store and the flags of the first boot, waits (about a minute) until the node is online with every route advertised, and only then continues the action. A join that never works for ten minutes abandons it, so Auto Scaling replaces the instance instead of putting a dead router in service. The key is never logged. The join script needs `python3` (Amazon Linux 2023 has it). Consumers set `RouterSetupVersion` to this release (or later) to use it; the user data, and so the launch template, changes with the script.
- **Breaking: the two CloudWatch alarms are no longer created** (`tailscale-cpu-alarm`, `tailscale-status-alarm`: CPU above 90% for 15 minutes, a failed status check, no actions attached). Monitoring is the estate's own; the next `pulumi up` deletes both alarms. A consumer that still wants them creates them itself.

## v1.27.0

- **`pkg/awsrouter` builds the fleet with [`github.com/truvity/asg`](https://github.com/truvity/asg).** The security group, its two rules, the role and instance profile, the launch template, the Auto Scaling group and its launch hook are now one `asg.New` box; the two CloudWatch alarms stay this package's own. Every resource keeps its logical name, physical name, parent and inputs (`Compat.Flat`, `Compat.Names`, `Compat.LaunchTemplateTagTypes`, `Compat.AssumeRolePolicy`), and the user data is unchanged, so the launch template keeps its version and nothing is refreshed or replaced. The one difference a preview shows is an in-place update of each Auto Scaling group: `waitForCapacityTimeout` `"0"`, which exists only in the provider and calls no AWS API, plus `healthCheckType` `EC2` and `healthCheckGracePeriod` 300, the values every group already has. `testdata/handbuilt/` keeps the resource set the hand-built fleet asked for, and `TestStepAKeepsTheHandBuiltResourceSet` holds the new one to it. The module now requires `pulumi-aws` v7.48.0 and the Pulumi SDK v3.268.0 (from `github.com/truvity/asg`).

## v1.26.2

- Dependency updates.

## v1.26.1

- Dependency updates.

## v1.26.0

- **`pkg/awsrouterspec` (new): `InstanceRoleName` and `HostnamePatterns` without the SDKs.** The two pure naming rules of a router fleet move to a package that imports the standard library only, so a config layer that only computes a fleet's role name or its known_hosts patterns no longer links Pulumi and `pulumi-aws`. `pkg/awsrouter` keeps both as thin wrappers with unchanged behavior and error text; a test fails if `pkg/awsrouterspec` ever gains a non-standard-library import. Additive, nothing existing changes.

## v1.25.1

- Dependency updates.

## v1.25.0

- **`pkg/tailnetspec` (new): `ServiceIP` and `ValidMagicDNSSuffix` without the SDKs.** The two pure rules move to a package that imports the standard library only, so a config layer that only computes a pinned service address or checks a MagicDNS suffix no longer links Pulumi and `pulumi-tailscale`. `pkg/tailnet` re-exports both unchanged; a test fails if `pkg/tailnetspec` ever gains a non-standard-library import. Additive, nothing existing changes.

## v1.24.2

- Dependency updates.

## v1.24.1

- **Fixed: `golang.org/x/net` v0.60.0 and go1.27.2.** The module's `x/net` (v0.58.0) and the go1.27.1 toolchain carried GO-2026-6617, GO-2026-6612 and GO-2026-6613 (HTTP/2 and `net/http`); `govulncheck` failed on every build. Both are bumped, with the dependencies `go get` moved along. No API change.

- **`pkg/hostaccess`: opkssh sign-in and OpenBAO host certificates for an EC2 host that is not a router.** `hostaccess.Render(Config, Options)` returns a `Bundle`: the small files to write (`/etc/hostaccess/hostaccess.env`, opkssh's providers and auth_id, the OpenBAO CA bundle; path, mode, content), the packages to install (`checkpolicy`) and the command that runs `hostaccess-setup.sh`, a version-pinned script published as the release asset `hostaccess-setup-vX.Y.Z.sh` and embedded in the module, so `SetupSHA256()` is the digest of what a host downloads. It installs the same pinned opkssh 0.16.0 and openbao-hostcert 0.13.0, checksum-verified and fail closed, with the same SSH lockdown and no home policy: `setup_opkssh` is the same text as `router-setup.sh`'s, and a test fails when either side changes alone. `Config.PrincipalSource` is `PrincipalIMDSHostname` (the default: the EC2 private DNS name from IMDSv2 `local-hostname`) or `PrincipalTailscale` (what a router does). With `imds-hostname` the certificate is signed once during setup, again at every boot (`openbao-hostcert-boot.service`) and every 12 hours with jitter; a failure is logged and sshd keeps its plain host key. `Validate` refuses principal patterns that could match outside one domain (empty, a bare `*`, no domain, a wildcard in the last two labels) and URLs carrying shell syntax. `Options.Delivery` picks download (about 1.8 KB of user data) or inline (about 9 KB as `gz+b64`, 20 KB plain); `Bundle.WriteFilesYAML` and `Bundle.Size` render and measure the cloud-config. `pkg/awsrouter` now aliases `OPKSSHConfig`, `HostCertConfig`, the presets, `NewOPKSSH`, `NewHostCert` and the pins from this package (one set of digests); its API, `router-setup.sh` and every rendered router user data are unchanged.

## v1.24.0

- **`pkg/awsrouter`: `FleetArgs.ExtraCIDRs`, more routes from one router fleet; `pkg/acl` and `pkg/mesh` approve them.** `ExtraCIDRs` lists further CIDRs the fleet advertises after `VPCCIDR`, for example a peered VPC reachable from the router's VPC. `DeployFleet` (and `ValidateRoutes`) refuse an entry that is not a CIDR or that repeats or overlaps `VPCCIDR` or another entry. `acl.Network.ExtraCIDRs` and `mesh.Network.ExtraCIDRs` carry the same list into the policy: each extra CIDR is auto-approved for the network router's tag (and for member clusters' routers on that network) and is a destination of the VPC tier next to `VPCCIDR`. Empty, the default, renders byte-identically to before; opt in by setting the field.

## v1.23.0

- **`pkg/acl`: `TierGroups`, the access-level to tier derivation.** Given a caller-owned table of level to `Tier` (VPC, in-cluster) and the roles a scope holds (`Holder`: a level and its directory groups), it returns the sorted, de-duplicated groups that reach each tier. The package never learns the caller's level names. Additive; nothing else changes.

- **`pkg/awsrouter`: `InstanceRoleName` and `HostnamePatterns`; `pkg/tailnet`: `ValidMagicDNSSuffix`.** `InstanceRoleName(environment, tailnet)` is the fleet's IAM role name and AWS name stem (`{environment}-tailscale-{tailnet}`), now exported so a caller that must name the role before the fleet exists does not restate the rule; `baseName` uses it, so no name changes. `HostnamePatterns(cidr, suffix)` turns a VPC CIDR and a tailnet MagicDNS suffix into the known_hosts glob patterns of exactly that VPC's AWS-assigned hostnames (one for an octet-aligned prefix, an enumeration for a split octet, refusals for a single address, IPv6, an over-wide enumeration or a non-ts.net suffix). `tailnet.ValidMagicDNSSuffix` is the one-label-under-ts.net rule. Additive.

## v1.22.0

- **`pkg/awsrouter`: `ResourcePrefix`, so the router fleets of several tailnets fit in one Pulumi stack.** `FleetArgs.ResourcePrefix` (and `TailscaleInstanceConfig.ResourcePrefix`) is prepended to the Pulumi resource name of each of the fleet's ten resources (`tailscale-sg` becomes `<prefix>tailscale-sg`). Empty, the default, keeps every name, so upgrading changes nothing. The AWS names still follow from `Environment` and `Tailnet`. A stack that sets a prefix on an existing fleet renames those resources in its state (`pulumi state rename`) or gives them aliases, and nothing is replaced.

## v1.21.0

- **`pkg/mesh`: the tailnet stack, from one `Inputs` value.** `mesh.Deploy` registers a tailnet's provider (from its OAuth client), its ACL (`pkg/acl`, over the networks and clusters the tailnet carries and the groups it resolves), the per-network router auth keys (each written to its network's account), the per-cluster router keys (SSM where `K8sKeyInSSM` says so, any other store through `K8sKeySink`), the split DNS (`SplitDNSEntries`: each member network's domain through its own resolver, the base domain through the hub's for tailnets the hub joins, extra domains, and per cluster `K8sSplitDNS`: `cluster.local` on one named owner, an EKS private-endpoint zone through the VPC resolver, a self-hosted cluster's own domain) and, on the primary tailnet, flow logs (`LoadFlowLogConfig`). `Inputs.Validate` refuses a hub on a non-primary tailnet. `Tailnet.FilterGroups` keeps the groups a tailnet's directory domain resolves. Nothing names a tailnet, a domain, a tag or a path: the caller's own part of the policy (manager tag, extra owners and grants) rides in `Inputs.Policy`, and keys rotate by month in the resource name, as `pkg/tailnet` does. Moved out of an estate's deploy glue; no resource name changes.

## v1.20.0

- **`pkg/awsrouter`: `DeployFleet`, `NewOPKSSH` and `NewHostCert`, the stack an estate wrote around `CreateTailscaleInstance`.** `DeployFleet` looks up the environment's VPC and public subnets by tag (`NetworkTags`, defaulting to `Environment`, `ManagedBy=pulumi` and `Type=public`) and creates the fleet in them, from one `FleetArgs` (`FleetArgs.InstanceConfig` is the same value for a caller that does its own lookups). It sets no SSH user CA, on purpose: people sign in through opkssh alone. `NewOPKSSH` and `NewHostCert` build the two optional inputs from what an estate decides (issuer, client, group; the OpenBAO names and principal patterns) with the artifacts pinned to the verified releases (`PinnedOPKSSHVersion` 0.16.0 and `PinnedHostCertVersion` 0.13.0) and their digests, so a caller never retypes a digest. No resource name changes.

## v1.19.1

- Dependency updates.

## v1.19.0

- **`pkg/awsrouter`: a router's first SSH host certificate is signed at
  boot, not on the renewal timer's first tick.** With `HostCert` set, a
  fresh router served only its plain host key until
  `openbao-hostcert.timer` first fired, 5 to 15 minutes after boot
  (`OnBootSec=5min` plus up to 10 minutes of jitter), so a client that
  trusts routers by `@cert-authority` alone refused it with "Host key
  verification failed" after every instance replacement.
  `router-setup.sh` now also writes `/usr/local/sbin/openbao-hostcert-boot.sh`,
  and `tailscale-join.sh` runs it right after `tailscale up` and before it
  completes the lifecycle action — on the first join, and on every later
  boot (a warm-pool instance starting into service re-signs rather than
  going InService on a certificate from before a long stop). The router
  is InService already presenting a CA-signed host key.
- The signing runs after the join, not earlier in `router-setup.sh`,
  because the certificate's principal is the router's tailnet name, which
  does not exist before `tailscale up`. It runs the service's own wrapper
  (`openbao-hostcert-run.sh`, with the service's `hostcert.env`) directly,
  not `systemctl start openbao-hostcert.service`: that unit is ordered
  after `tailscale-join.service`, so starting it from inside the join
  would wait on the join itself.
- **Bounded and fail-safe.** At most 3 attempts of 45 seconds each, 5 and
  10 seconds apart (under 3 minutes in all, against the lifecycle hook's
  15-minute heartbeat). An unreachable OpenBAO, a refused login or sign,
  or a hang is logged (`openbao-hostcert-boot: … NOT signed at boot`),
  sshd keeps serving the plain host key, the timer retries on its own
  schedule, and the script still exits 0: it never fails or holds up the
  join, the lifecycle action or routing. Without `HostCert`, or when
  `setup_hostcert` rolled back its sshd drop-in, nothing runs.
- The timer is unchanged and still renews the certificate every 12 hours.
- Every router's user data changes only in the pinned `router-setup.sh`
  digest; the launch template gets a new version and the instance refresh
  replaces every router.

## v1.18.0

- **`pkg/awsrouter`: the image is Amazon's standard AL2023 arm64 image,
  never a minimal one.** The lookup's name filter `al2023-ami-*-arm64`
  also matched `al2023-ami-minimal-*` (no AWS CLI, a 2 GiB root volume),
  the ECS-optimized images and every kernel line, and "most recent" picked
  whichever was published last — routers rolled onto a minimal image, and
  the family could flip between rolls. The filter is now
  `al2023-ami-2023.*-kernel-<kernel>-arm64` (the standard images' own
  prefix, which no minimal or ECS image carries), plus `architecture=arm64`.
  Amazon publishes all kernel lines of a release at the same instant, so
  the kernel line is pinned too: a new input,
  `TailscaleInstanceConfig.Image` (`ImageConfig{Kernel}`), defaults to
  `DefaultImageKernel`, 6.18 (Amazon's current `kernel-default`); anything
  but `<major>.<minor>` is refused, so no wildcard reaches the filter. The
  root device name still comes from the lookup (`/dev/xvda`).
- A fleet on a minimal image gets a new launch-template version with the
  standard image, and the instance refresh replaces every router. The
  user data does not change beyond the `router-setup.sh` pin.
- `docs/safety.md`'s known issue on the image pattern is resolved.

## v1.17.0

- **`pkg/awsrouter`: routers get an 8 GiB root volume instead of the
  image's own.** The launch template had no block device mapping, so the
  root volume was whatever the image said, and the image lookup
  (`al2023-ami-*-arm64`, most recent) also matches Amazon's `minimal`
  images, whose root volume is 2 GiB: a router ran at ~80% full, and
  cloud-init's 1 GiB swap file failed with ENOSPC. The launch template now
  maps the image's own root device name (from the lookup, never a
  constant) to an encrypted EBS volume deleted with the instance, sized by
  the new `TailscaleInstanceConfig.RootVolume` (`RootVolumeConfig{SizeGiB,
  Type}`): the zero value is 8 GiB `gp3`, a smaller size than 8 GiB (the
  standard image's own snapshot) or a type other than `gp3`/`gp2` is
  refused. Encryption uses the account's default EBS key.
- **The swap file moves from cloud-init to `router-setup.sh`, and fits
  the disk.** The user data's `swap:` block is gone; `router-setup.sh`
  creates the 1 GiB `/swapfile` (and its fstab line) only when the root
  filesystem has room for it plus 1 GiB kept free, and otherwise logs
  `swap: skipped, N MiB free on /, need 2048 MiB …` and carries on. A
  swap file that fails to activate is removed and logged, never a failed
  setup.
- **journald is capped at 200 MB** (`/etc/systemd/journald.conf.d/99-size-cap.conf`,
  `SystemMaxUse=200M`); its default is 10% of the filesystem.
- **`tailscale-join.sh` is single-flight.** The cloud-final drop-in and
  the systemd unit both start it at boot, and two concurrent passes raced
  (a dnf GPG-check failure on the first attempt, a second
  complete-lifecycle-action with no action left). It now takes `flock -n`
  on `/run/tailscale-join.lock`; a second pass logs `another pass holds the
  lock` and exits 0, leaving the join to the first. Without `flock` or a
  writable `/run`, a pass runs unlocked, as before.
- Every router's user data changes (the swap block, the pinned
  `router-setup.sh` digest) and the launch template gains the root
  volume, so bumping `RouterSetupVersion` is a new launch-template version
  and a refresh of every router.

## v1.16.0

- **`pkg/awsrouter`: certificate login can be dropped from an opkssh
  router without loosening it.** The SSH lockdown (`PubkeyAuthentication
  yes`, `PasswordAuthentication no`, `KbdInteractiveAuthentication no`,
  `AuthorizedKeysFile none`, `LogLevel VERBOSE`), taking `ssh` off the
  `public` firewalld zone, and the `sshd -t` gate after it now belong to
  neither login path: `router-setup.sh` writes them to their own
  `/etc/ssh/sshd_config.d/10-ssh-login.conf` whenever `TrustedUserCAKeys`
  **or** `OPKSSH` is set, and `10-user-ca.conf` keeps only
  `TrustedUserCAKeys` and `AuthorizedPrincipalsFile`. Before this, the
  lockdown rode on certificate login alone, so an opkssh-only router kept
  static-key login possible (`AuthorizedKeysFile` at sshd's default) and
  `ssh` in the `public` zone — contrary to `docs/safety.md`, which already
  said either input puts SSH on `tailscale0` only. No input changes:
  empty `TrustedUserCAKeys`/`AuthorizedPrincipals` with `OPKSSH` set now
  means "opkssh, no CA trusted, fully locked down". A router with neither
  input renders and behaves as before (`TestRouterSetupDefaultEffectiveConfig`);
  `TestRouterSetupSSHLoginLockdownIndependentOfUserCA` pins the lockdown
  for certificates only, opkssh only, and both.

## v1.15.0

- The `tailscaled` chart pins `tailscale/tailscale` to `1.102.4` instead of the floating `stable` tag; Renovate now owns the bump.
- README gains `Consumers` and `Neighbours`; `docs/doctrine.md` points at the policy component contract; ci-workflows pins moved to v3.13.1.

## v1.14.0

- **BREAKING: the `tsdns` chart and its CoreDNS image are removed.**
  Split-DNS mechanism now lives entirely in `pkg/tailnet.NewSplitDNS`,
  which is unchanged: point it at a resolver of your own instead of at a
  `tsdns` ClusterIP (see the [README](README.md#the-model)). tsdns's only
  consumer stopped using it on 2026-09-05, and its last change was
  2026-09-04. **v1.13.0 is the last version that shipped the `tsdns`
  chart and image**; that version, and every earlier one, remains
  published at `oci://ghcr.io/truvity/charts/tsdns` and is unaffected by
  this removal. `docs/reference.md`, `docs/doctrine.md` and
  `docs/safety.md` drop their `tsdns` sections; see
  [docs/adoption.md](docs/adoption.md#upgrading) for what an upgrade
  changes.

## v1.13.0

- **`pkg/awsrouter`: optional SSH host-certificate renewal**, via
  `truvity/openbao`'s `cmd/openbao-hostcert` — a router signs its own
  SSH host key with a short-lived certificate from an OpenBAO AWS IAM
  auth login, so a client trusts one `@cert-authority` line instead of
  pinning every router's own host key. `TailscaleInstanceConfig.HostCert`
  (`*HostCertConfig`, nil or `Enabled: false` off by default, the same
  staged-rollout convention `OPKSSHConfig` takes) names the release
  (`ArtifactVersion`, a per-`GOARCH` `ArtifactSHA256` — this package
  deploys `arm64` only), the OpenBAO connection (`Address`, `CABundle`,
  `Namespace`, `AuthMount`, `AuthRole`, `ServerIDHeader`, `SSHMount`,
  `SSHRole`) and `PrincipalPatterns` — `path.Match` globs
  `openbao-hostcert`'s own `--principal-pattern` refuses to request a
  principal outside of. `router-setup.sh` downloads the pinned archive
  by checksum (fail closed on mismatch, same contract opkssh's own
  downloads take), installs the binary plus a systemd service and timer
  whose unit content ships in this script itself (not a second
  checksummed download), and a small wrapper that derives the router's
  own tailnet hostname fresh on every run from `tailscale status
  --peers=false --json` — no new package, `grep`/`sed` are already on
  AL2023. See `docs/safety.md`'s "Host-certificate renewal: the
  principal pattern is the real boundary" for why OpenBAO's own SSH
  secrets engine cannot restrict a host role's domain by CIDR or glob
  (checked against its source), and why the client's own
  `@cert-authority` pattern — never the whole tailnet domain for one
  environment's CA — is what actually closes that gap.
  `TestUserDataDefaultUnchanged` proves `HostCert` nil renders
  byte-for-byte what a router without this input renders.

## v1.11.0

- **Fix: opkssh now installs on Amazon Linux 2023.** v1.10.0's `OPKSSH`
  input ran opkssh's own upstream `scripts/install-linux.sh`, whose
  `determine_linux_type()` recognizes only `/etc/redhat-release`,
  `/etc/debian_version`, `/etc/arch-release`, or an `/etc/os-release`
  with `ID_LIKE=*suse`. AL2023 has none of these (`ID=amzn`,
  `ID_LIKE=fedora`, no `/etc/redhat-release`) — checked against every
  opkssh release through its own `main` branch as of this fix, none
  recognize AL2023 — so the install always failed "Unsupported OS
  type", silently (the error was swallowed into a shell variable), and
  the router's own fail-closed design then removed the opkssh drop-in
  and left the router without opkssh, correctly but without opkssh.
  `pkg/awsrouter` now OWNS the install steps for AL2023 instead of
  depending on that script: creating the `opksshuser` account,
  installing the checksum-verified binary, compiling and loading the
  SELinux module when enforcing, and writing the sshd
  `AuthorizedKeysCommand` drop-in — the same steps that script performs
  for a redhat-family host, which AL2023 is. `OPKSSHConfig` drops
  `InstallScriptURL`/`InstallScriptSHA256` (no longer downloaded); every
  other field is unchanged. There is now no `--no-home-policy` flag to
  get right or assert after the fact — the owned steps never write
  `/etc/sudoers.d/opkssh` at all.

- **Bootstrap split: user data is now a small download, not the whole
  router.** Everything the single cloud-init template used to render
  directly — chrony, audit rules, persistent journald, sshd hardening,
  the tailnet repo and join unit, and the certificate-login and opkssh
  blocks above — now lives in `router-setup.sh`: one generic,
  version-pinned script every router downloads and checksum-verifies
  (fail closed on either a download failure or a mismatch) before
  running. It is published as this release's `router-setup-v1.11.0.sh`
  GitHub Release asset and embedded in the Go module
  (`pkg/awsrouter/bootstrap.go`), so the sha256 a consumer's own build
  computes from the embedded copy is always the sha256 of the asset a
  router downloads — the same git blob, at the same tag. A new required
  field, `TailscaleInstanceConfig.RouterSetupVersion` ("X.Y.Z", no
  leading "v" — normally the version the caller's own `go.mod` pins),
  builds that download URL.

  This exists because EC2 caps user data at 16 KiB and a real router,
  with certificate login and opkssh both configured, was rendering
  16,120 of those 16,384 bytes — 264 bytes of headroom from a hard
  failure at the next added byte. The same router's user data is now a
  few KiB with every feature enabled (`pkg/awsrouter/userdata_test.go`'s
  `TestUserDataFitsEC2Limit` now checks an 8 KiB generous limit, not the
  pre-split 200-byte margin `TestUserDataOPKSSHWithCertificateLoginFitsEC2Limit`
  used to need).

  Behavior for a router with neither optional feature is unchanged —
  `pkg/awsrouter/router_setup_test.go` runs `router-setup.sh` for real,
  with real bash, against a throwaway root and proves the effective
  configuration (every file sshd and systemd actually read, and their
  content/mode) matches what the pre-split template rendered directly.
  Router egress to github.com, already needed for opkssh's own
  artifacts, now also carries this download — see docs/safety.md.

## v1.10.1

- **Guard: every invoke in `pkg/awsrouter` now proves it carries an
  explicit provider.** `ec2.LookupAmi` and `aws.GetCallerIdentity` already
  passed `pulumi.Provider(awsProvider)` — the same provider the package's
  resources use — so no behavior changes here. But an invoke missing that
  option passes every unit test under the SDK's default mocks (it silently
  falls back to the ambient default provider) and only fails at `pulumi
  preview`, on an estate that disables default providers. A new mocks-level
  test (`pkg/awsrouter/router_test.go`) fails any invoke whose mock request
  carries no provider reference, so a future regression is a unit-test
  failure instead of a broken preview.

## v1.10.0

- **New: `pkg/awsrouter`'s `OPKSSHConfig`** — optional OIDC sign-in via
  [opkssh](https://github.com/openpubkey/opkssh), additive to the
  certificate login `TrustedUserCAKeys`/`AuthorizedPrincipals` already
  provide (v1.7.0): `AuthorizedKeysCommand` and `TrustedUserCAKeys` are
  independent sshd mechanisms, so a router can carry either, both, or
  neither, and this input never touches the certificate-login files. When
  set, cloud-init removes `ec2-instance-connect` first (some AL2023 AMIs
  ship it pre-enabled with its own `AuthorizedKeysCommand`, which would
  silently override opkssh's, and would also make install-linux.sh's own
  sshd drop-in filename unpredictable), downloads the pinned opkssh
  binary, `opkssh.te` and `install-linux.sh`, verifying each against its
  sha256 first — a mismatch aborts the install, fail closed — then runs
  `install-linux.sh --no-home-policy` (creating the `opksshuser` account,
  loading the SELinux module AL2023's enforcing policy needs, wiring
  `AuthorizedKeysCommand`, and — because of the flag — never installing
  the passwordless `sudoers.d` rule or the `~user/.opk/auth_id`
  self-service policy install-linux.sh defaults to, which would let a
  login user grant themselves extra identities outside the
  roster-rendered `/etc/opk/auth_id`; the script asserts the sudoers file
  was not created rather than trusting the flag silently), writes
  `/etc/opk/providers` and `/etc/opk/auth_id`, and only then runs
  `sshd -t`: on failure, or any earlier fail-closed abort, it removes
  just the opkssh drop-in and leaves the previously running sshd
  untouched. `nil`, or `OPKSSHConfig.Enabled` false (the default), and the
  user data is byte-for-byte what it was before this input existed, so
  upgrading replaces no router. Stacked on an existing certificate login,
  opkssh's pinned artifacts leave a much tighter margin against EC2's
  16 KiB user-data limit than before — see
  [safety.md](docs/safety.md#pkgawsrouter-opksshs-tight-margin-against-the-16-kib-limit).

## v1.9.0

- **New: `pkg/acl`'s `Policy.ExtraCIDRGrants` / `CIDRGrant`** — `Grant`'s
  sibling escape hatch for the one shape its own doc comment names and
  refuses to grow into: a destination that is an address rather than a
  tag. A tagged device reaching one address behind a subnet router (a
  private gateway's pinned ClusterIP, rather than the whole VPC CIDR the
  router already advertises) carries no tag of its own for a `Grant` to
  name, and is neither a VPC/Service-CIDR tier (those are GROUP-sourced)
  nor a router's own reachability rule. `CIDRGrant` is the same shape as
  `Grant` otherwise — one tag, one address, a required, spelled-out port
  list — and `Validate` refuses an empty port list the same way. Optional;
  a `Policy` with no `ExtraCIDRGrants` renders byte-identical ACLs to
  before this version.

## v1.8.0

- **New: `pkg/acl`'s `Policy.ExtraGrants` / `Grant`** — one narrow,
  explicit tag-to-tag accept rule (a single source tag, a single
  destination tag, a required, spelled-out port list) for access that
  fits neither the VPC/Service-CIDR tiers nor a router's own
  reachability rule: an application box outside every cluster that one
  cluster's egress identity needs to reach on one port, for instance.
  `Validate` refuses a Grant with an empty port list rather than
  defaulting it to the whole tag. Optional; a `Policy` with no
  `ExtraGrants` renders byte-identical ACLs to before this version.

## v1.7.1

- **`pkg/awsrouter`: routers no longer carry `AmazonSSMManagedInstanceCore`.**
  The managed policy granted `ssm:GetParameter` on every parameter, and
  Session Manager was never a way into a router. A router is replaced to
  pick up the new role policy.
- **`pkg/awsrouter`: the join log reaches the serial console**, so a
  router that failed to join the tailnet can be diagnosed with
  `get-console-output`.

## v1.7.0

- **`pkg/awsrouter`: optional SSH user-certificate login.**
  `TrustedUserCAKeys` and `AuthorizedPrincipals` let a router fleet admit
  OpenSSH user certificates from the CAs the caller names, for the
  principals it names per login user; SSH then arrives over the tailnet
  interface only. With neither input the user data renders byte-for-byte
  as in 1.6.1, so upgrading replaces no router.
- **`pkg/acl`**: the documentation now says the `ssh` section is Tailscale
  SSH; routers that run OpenSSH need port 22 in an ACL.
- gRPC updated for GO-2026-6443 and GO-2026-6348 (transitive).

## v1.6.1

- **`tailscaled`: the default memory limit is 512Mi.** 128Mi OOM-killed a
  userspace router under load.

## v1.6.0

- **`tsdns`: opt-in per-query logging** (`debugLog`), tagged with the
  server block that answered. Off by default; the Corefile with it off is
  byte-identical to 1.5.0.
- The CoreDNS image moves to v1.14.7.

## v1.5.0

- **`tsdns`: opt-in catch-all forward** (`catchAll`), so a pod can use
  tsdns as its only nameserver.

## v1.4.0

- **`pkg/awsrouter`**: the EC2 subnet-router fleet.

## v1.3.0

- **`pkg/tailnet`**: the tailnet's policy, keys, split DNS and flow logs
  as a Pulumi component.

## v1.2.0

- **`pkg/acl`**: a pure builder for the tailnet policy.

## v1.1.0

- **`values.schema.json`** for both charts: an unknown key fails the
  render.

## v1.0.0

- First release: the `tailscaled` and `tsdns` charts and the Go module
  skeleton.
