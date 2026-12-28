# Reference

Every value of the chart and every input and output of the Go packages.
For the chart, `charts/tailscaled/values.yaml` carries the same keys with
their defaults, and `values.schema.json` is the authority on types: an
unknown key fails the render. For the Go packages, the package documentation
(`go doc github.com/truvity/tailscale/pkg/<name>`) is the authority.

## tailscaled

A subnet router: one Deployment and, optionally, its ServiceAccount, both
named from the values below and placed in the release namespace. Userspace
networking (`TS_USERSPACE=true`): no `NET_ADMIN`, no tun device, works on any
CNI; traffic for the advertised routes is proxied by the process. Each
replica is its own ephemeral tailnet node: state is held in memory
(`TS_STATE_DIR` is empty, so `tailscaled` runs with `--state=mem:`) and
nothing is written back to a Secret (`TS_KUBE_SECRET` is empty), so the pod
needs no RBAC. A pod that is stopped logs out and leaves the tailnet; see
[safety.md](safety.md#tailscaled-ephemeral-replicas). `tailscale up` always
carries `--accept-dns=false`.

| Value | Default | Notes |
|---|---|---|
| `advertiseRoutes` | `""` | comma-separated CIDRs, `--advertise-routes`; auto-approve each for the router's tag in the tailnet policy |
| `hostname` | `""` | the router's tailnet name, `--hostname` |
| `extraArgs` | `""` | appended to `TS_EXTRA_ARGS` after the flags above |
| `secretName` | `tailscaled-auth-key` | the Secret holding the auth key, mounted read-only at `/secrets`; yours to create |
| `secretKey` | `auth-key` | the key inside it; passed as `TS_AUTH_KEY=file:/secrets/<secretKey>` |
| `replicaCount` | `2` | integer, `0` or more |
| `image.repository` | `tailscale/tailscale` | |
| `image.tag` | `stable` | a moving tag; pin a version to make the render say what runs |
| `image.digest` | `""` | `sha256:<64 hex>`; renders `repository:tag@digest`. The digest decides what runs, so change it together with the tag: a set digest keeps the old image when a chart upgrade moves the default tag |
| `image.pullPolicy` | `IfNotPresent` | `Always`, `IfNotPresent` or `Never` |
| `nameOverride` | `""` | replaces `tailscaled` as the Deployment's name, its `app.kubernetes.io/name` label and selector, and the ServiceAccount's name; a DNS label. Two releases in one namespace need different names, and each router its own `hostname`. Changing it on a live release replaces the Deployment |
| `serviceAccount.create` | `true` | `false`: the pod uses an existing ServiceAccount of the same name |
| `serviceAccount.name` | `null` | `null`: the Deployment's name; a string must be non-empty |
| `serviceAccount.annotations` | `{}` | string values |
| `podAnnotations`, `podLabels` | `{}` | string values; `app.kubernetes.io/name` (`tailscaled`, or `nameOverride`) is always set and is the selector |
| `priorityClassName` | `""` | |
| `nodeSelector` | `{}` | |
| `tolerations` | `[]` | |
| `affinity` | `{}` | |
| `topologySpreadConstraints` | `[]` | |
| `resources` | requests `cpu: 10m`, `memory: 128Mi`; limit `memory: 512Mi` | no CPU limit on purpose; see [safety.md](safety.md#tailscaled-512mi-and-no-cpu-limit) |
| `global` | — | accepted and ignored, for umbrella charts |

The pod runs as UID/GID 65532, non-root, with the `RuntimeDefault` seccomp
profile, every capability dropped and no privilege escalation.

## cmd/api-exporter

An image, `ghcr.io/truvity/tailscale/api-exporter`, that serves one
tailnet's device state from the Tailscale API as Prometheus metrics. Each
scrape of `/metrics` is one call to the device list with all fields; nothing
is cached. Run one replica per tailnet and scrape it every minute or more.

The OAuth client it runs as needs two read scopes, `devices:core:read` and
`devices:routes:read`, and the exporter asks for exactly those. A client
with fewer is refused at its first scrape, which reports
`tailscale_api_exporter_up 0`; the process keeps running. An OAuth client
that creates this one (with the Pulumi provider's `OauthClient`) must itself
hold the `oauth_keys` write scope and both read scopes.

| Input | Default | Notes |
|---|---|---|
| `TAILSCALE_OAUTH_CLIENT_ID` | required | the client's ID |
| `TAILSCALE_OAUTH_CLIENT_SECRET` | required | its secret |
| `TAILSCALE_TAILNET` | `-` | the tailnet; `-` is the client's own |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error`; logs are JSON on stderr |
| `--listen-address` | `:9250` | `/metrics` |
| `--probe-address` | `:9251` | `/health/live` and `/health/ready`, neither of which calls the API |
| `--api-timeout` | `30s` | bound on one scrape's API call |

| Metric | Labels | Value |
|---|---|---|
| `tailscale_devices_online` | `id`, `name`, `hostname` | 1 when the device is connected to the control plane or was seen within 5 minutes, else 0 |
| `tailscale_devices_routes_advertised` | same | the subnet routes it advertises |
| `tailscale_devices_routes_enabled` | same | the advertised routes that are enabled (approved); never more than advertised |
| `tailscale_devices_last_seen_timestamp` | same | when the control plane last saw it (the scrape time while connected); absent for a device never seen |
| `tailscale_devices_authorized` | same | 1 when the device is authorized on the tailnet, 0 when it waits for an admin's approval |
| `tailscale_devices_key_expiry_timestamp` | same | when the device's node key expires, in seconds since the epoch; absent while key expiry is disabled for the device or the API gives no expiry |
| `tailscale_api_exporter_up` | | 1 when the scrape's API call succeeded; on 0 no device series is reported |
| `tailscale_api_exporter_devices` | | the devices reported |
| `tailscale_api_exporter_scrape_duration_seconds` | | the API call's duration |

`id` is the device's node ID (its legacy numeric ID when the API gives no node
ID). A router is a device with `tailscale_devices_routes_advertised > 0`.
Alert on the absence of `tailscale_devices_online` for a tailnet: it is what
tells you the other device alerts cannot fire.

## pkg/acl

`acl.Build(acl.Policy) (string, error)` renders the whole tailnet policy
document — `tagOwners`, `acls`, `autoApprovers` — as indented JSON, the
string `tailnet.NewACL` takes. Input order never changes the output.
`Policy.Validate()` is called first; [safety.md](safety.md#pkgacl) lists what
it refuses.

### `Policy`

| Field | Default | Notes |
|---|---|---|
| `ManagerTag` | `infra-manager` (`acl.DefaultManagerTag`) | owned by `autogroup:admin`; owns every router tag. Scope the tailnet's OAuth client to this tag alone |
| `ExtraTagOwners` | none | `map[tag][]owner`, rendered verbatim; tags without the `tag:` prefix |
| `Networks` | none | one per network with an EC2 (or other) router |
| `Clusters` | none | members and non-members alike |
| `Ceiling` | none (`nil`: no bound, output unchanged) | bounds the destination of every rendered rule; see [`Ceiling`](#ceiling) |

### `Network`

| Field | Notes |
|---|---|
| `Name` | required, unique; `Cluster.Network` refers to it |
| `VPCCIDR` | required; the VPC tier's destination, auto-approved for `RouterTag` |
| `RouterTag` | required; without the `tag:` prefix |
| `ExtraCIDRs` | optional further routes the router advertises (a peered VPC, say); each is auto-approved like `VPCCIDR` and joins it as a VPC-tier destination |

### `Cluster`

| Field | Notes |
|---|---|
| `Name` | required, unique |
| `Network` | the `Network.Name` the cluster lives on; must exist for a member |
| `ServiceCIDR` | the in-cluster tier's destination; empty means no in-cluster tier |
| `RouterTag` | overrides `k8s-<Name>-router` (without `tag:`) |
| `Member` | `true`: the cluster's own router joins this tailnet and gets its tag, rules and approvals. `false`: nothing of its own, but its `VPCGroups` still reach the network router |
| `VPCGroups` | directory group emails that reach the network's VPC CIDR and the routers on it |
| `InClusterGroups` | directory group emails that reach the Service CIDR |

### `Ceiling`

A destination bound for one tailnet: the outer limit a rendered rule must stay
inside. It refuses; it never adds, rewrites or clips a rule. `acl.Build` checks
it only when `Policy.Ceiling` is set; a consumer can also call `Validate`,
`CheckDst` and `Within` itself, to check a row before merging it or a
requested ceiling against a registered one.

| Field | Notes |
|---|---|
| `Destinations` | the entries a destination must fall inside. Empty admits nothing |
| `Routes` | optional canonical prefixes bounding `autoApprovers.routes`. Empty leaves routes unchecked |

Each `Destination`:

| Field | Notes |
|---|---|
| `CIDR` | a canonical prefix (`10.0.0.0/16`; a host is a `/32` or `/128`). Exactly one of `CIDR` or `Tag` |
| `Tag` | a tag name without the `tag:` prefix |
| `Ports` | required: `*`, `443` or `8000-8100`, each within 1-65535 |

- `Validate()` refuses a malformed ceiling (see [safety.md](safety.md#pkgacl)).
- `CheckDst(dst)` takes a rendered destination, `10.0.0.5/32:443,8443` or
  `tag:x:22`, and refuses it unless it is inside the ceiling. A prefix is
  admitted by the entries whose prefix contains it, with the ports of those
  entries pooled; it is not admitted by two entries that are its halves. A tag
  is admitted by an entry that names it. Anything else (`autogroup:internet:*`,
  `group:x:*`, a host name, a bare address, a prefix with host bits set) is
  refused. The ports are split off at the last colon, so IPv6 prefixes work.
- `Within(outer)` refuses a ceiling that reaches beyond `outer`, naming each
  entry that does. A nil ceiling is unbounded and is within nothing. When
  `outer` has `Routes`, so must the ceiling, and each route must lie inside one
  of them; when `outer` has none, routes are not compared.
- `CheckRoute(route)` refuses a route outside `Routes`. With no `Routes` every
  route is accepted.

With `Policy.Ceiling` set, `Build` (and `Policy.CheckCeiling()`, which
`mesh.Inputs.Validate` calls before the provider is registered) checks every
destination of every rendered rule: the VPC and in-cluster tiers, the router
tags, and all three `Extra*Grants`. A ceiling therefore has to list the
prefixes and router tags the model itself derives, with at least the ports the
derived rules use (`*`); it cannot be narrower than the derived tiers, because
nothing is clipped. Every violation is reported, one line each, in rule order:

```
acl: rule 3 destination 10.99.0.0/16:* is outside the tailnet ceiling (nearest entry 10.65.0.0/16 ports *)
```

With `Routes` set, every key of the rendered `autoApprovers.routes` must also
lie inside one of the listed prefixes, so the default route `0.0.0.0/0` is
refused unless it is listed. Route violations follow the rule violations, in
sorted order:

```
acl: autoApprovers.routes 10.99.0.0/16 is outside the tailnet ceiling routes (no entry covers it)
```

`Routes` bounds the auto-approved routes only; it neither widens nor narrows
`Destinations`, and an empty `Routes` bounds nothing.

The number is the zero-based position in the rendered `acls`. A non-nil
`Ceiling` with no `Destinations` admits nothing, so it refuses any policy that
renders a rule.

### What it renders

For the model in the [README](../README.md#install-and-a-worked-example):

- `tagOwners`: the manager tag owned by `autogroup:admin`, every network
  router tag and every member cluster's router tag owned by the manager tag,
  plus `ExtraTagOwners`. An `ExtraTagOwners` entry for a router tag adds its
  owners after the manager tag, each once.
- `acls`, in this order: per member cluster, `VPCGroups` → `<VPCCIDR>:*` and
  `InClusterGroups` → `<ServiceCIDR>:*`; per network, every `VPCGroups` of any
  cluster on it (members and non-members, deduplicated) → `tag:<router>:*`;
  per member cluster, `VPCGroups` → its router tag. None of these has a
  router tag as its source, and nothing reaches `autogroup:member`:
  Tailscale's filter is stateful, so replies to a connection a member opens
  need no rule, and a rule from a router tag to `autogroup:member:*` would
  let a router open connections to every member device.
- `autoApprovers.routes`: each `VPCCIDR` for its network's router tag and for
  every member cluster's router on that network; each `ServiceCIDR` for its
  cluster's router tag.

No `ssh` section (that configures Tailscale SSH, which nothing here uses) and
no `groups` section (membership comes from directory sync).

## pkg/tailnet

Thin wrappers over the Tailscale Pulumi provider. Every resource is
top-level and named by the caller, and the provider comes in through
`pulumi.Provider(...)` in `opts`.

| Function | Creates | Notes |
|---|---|---|
| `NewACL(ctx, name, doc, opts...)` | `tailscale.Acl` | `OverwriteExistingContent: true`: the stack is the policy's sole owner |
| `NewRouterKey(ctx, name, RouterKeyArgs, opts...)` | `tailscale.TailnetKey` | reusable, ephemeral, preauthorized, carrying one tag. The key is `key.Key`, a secret Output the caller stores. Pass the ACL in `pulumi.DependsOn` |
| `NewSplitDNS(ctx, name, domain, nameserver, opts...)` | `tailscale.DnsSplitNameservers` | one domain to one nameserver, for every tailnet client |
| `NewS3FlowLogs(ctx, name, S3FlowLogs, opts...)` | `tailscale.LogstreamConfiguration` | network flow logs to S3 through an assumed role (a Tailscale plan feature) |
| `RotationSuffix(t)` | — | `YYYY-MM` in UTC; append it to a key's resource name and a new month's apply replaces the key |
| `ServiceIP(cidr, offset)` | — | the IPv4 address `offset` past the CIDR's base, refused if outside it: `ServiceIP("172.20.0.0/16", 53)` is `172.20.0.53` |

| Type | Field | Default | Notes |
|---|---|---|---|
| `RouterKeyArgs` | `Tag` | *required* | with the `tag:` prefix; the policy must own it |
| | `Expiry` | 90 days (`tailnet.DefaultKeyExpiry`) | the stack must apply at least once inside it |
| `S3FlowLogs` | `Bucket`, `Region`, `RoleARN` | *required*, all three | |

## pkg/hostaccess

opkssh OIDC sign-in and OpenBAO-signed SSH host certificates for an EC2 host
that is **not** a tailnet router (Amazon Linux 2023, arm64). `pkg/awsrouter`
does this for routers from `router-setup.sh`; this package is the reusable
part, with the same pinned artifacts, the same install steps and the same
security posture. It imports no cloud SDK and no Pulumi.

```go
cfg := hostaccess.Config{
    OPKSSH: hostaccess.NewOPKSSH(hostaccess.OPKSSHPreset{
        Issuer: "https://idp.example.com/realms/ops", ClientID: "opkssh",
        User: "ec2-user", Group: "ops",
    }),
    HostCert: hostaccess.NewHostCert(hostaccess.HostCertPreset{
        Address: "https://openbao.example.internal", AuthMount: "aws", AuthRole: "host",
        ServerIDHeader: "openbao.example.internal", SSHMount: "ssh-host", SSHRole: "host",
        PrincipalPatterns: []string{"ip-10-68-*.eu-west-3.compute.internal"},
    }),
    // PrincipalSource empty is hostaccess.PrincipalIMDSHostname.
}
bundle, err := hostaccess.Render(cfg, hostaccess.Options{Version: "1.25.0"})
files, err := bundle.WriteFilesYAML(hostaccess.EncodingPlain, 2) // under `write_files:`
n, err := bundle.Size(hostaccess.EncodingPlain)                  // bytes added to user data
```

| Name | What |
|---|---|
| `Config{OPKSSH, HostCert, PrincipalSource}` | the inputs; at least one of the two features enabled. `OPKSSHConfig`, `HostCertConfig`, the presets, `NewOPKSSH`, `NewHostCert` and the pins are the ones `pkg/awsrouter` re-exports |
| `Config.Validate()` | refuses a malformed digest, a URL with shell syntax, empty providers or identities, `root`, and principal patterns that can match outside one domain |
| `Render(Config, Options) (*Bundle, error)` | `Options.Delivery` is `DeliveryDownload` (default; needs `Options.Version`, the release the module is pinned to) or `DeliveryInline` |
| `Bundle.Packages` | install first: `checkpolicy` when opkssh is on (it compiles the SELinux module) |
| `Bundle.Files` | `[]File{Path, Mode, Content}`: `/etc/hostaccess/hostaccess.env` (0600), `opkssh-providers`, `opkssh-auth_id` (0600), `hostcert-ca.pem` (0644, when set); the script itself (0755) when inline |
| `Bundle.Commands` | the shell command(s) to run, as root, after the files are written; download-and-verify then run, or run |
| `Bundle.WriteFilesYAML(enc, indent)` | the files as cloud-config `write_files` items; `EncodingGzipBase64` uses cloud-init's `gz+b64` |
| `Bundle.Size(enc)` | the bytes the files and commands add to user data |
| `SetupScript()`, `SetupSHA256()`, `SetupURL(v)`, `SetupAssetName(v)` | the script, its digest and its release-asset URL |

**Principal.** `PrincipalIMDSHostname` reads IMDSv2 `local-hostname` (a PUT
for a token, then the token on the GET), the EC2 private DNS name such as
`ip-10-68-1-2.eu-west-3.compute.internal`, checks it is a plain DNS name, and
passes it as `--principal`; `openbao-hostcert` checks it against the patterns
again. `PrincipalTailscale` is the router's `tailscale status` lookup, and
there the caller runs `/usr/local/sbin/openbao-hostcert-boot.sh` after the
join.

**Renewal.** With `imds-hostname` the first certificate is signed during
setup, again at every boot (`openbao-hostcert-boot.service`, so a stopped and
restarted host never waits on the timer) and every 12 hours with up to 10
minutes of jitter (`openbao-hostcert.timer`). Bounded and fail-safe: three
attempts of 45 s; on failure sshd keeps its plain host key and the timer
retries.

**Size.** The script is about 16 KB, so it is not inlined by default.
Download delivery adds about 1.8 KB to user data (the files plus one
`curl | sha256sum -c` command) and needs egress to github.com, as the opkssh
artifacts do. `DeliveryInline` with `EncodingGzipBase64` adds about 9 KB;
plain inline is about 20 KB and does not fit EC2's 16 KiB. Both numbers are
asserted in `TestBundleSizes`.

**Not touched.** This package does no firewalling and opens no port: the
security group is the consumer's. It removes `ec2-instance-connect` (it would win over
opkssh's `AuthorizedKeysCommand`) and, with opkssh on, writes
`10-ssh-login.conf` (`AuthorizedKeysFile none`, no passwords): the EC2 key
pair no longer logs in.

**Shared with the routers.** `setup_opkssh`, `setup_ssh_login`, `fetch_verify`
and the other opkssh helpers, the boot signer and the renewal timer are the
same text in `hostaccess-setup.sh` and `router-setup.sh`;
`TestSharedWithRouterSetup` fails when one changes without the other.

## pkg/awsrouter

`awsrouter.CreateTailscaleInstance(ctx, logger, awsProvider, config)`
creates one router fleet. Its AWS names are `<Environment>-tailscale-<Tailnet>`;
its Pulumi resource names are fixed (`tailscale-sg`, `tailscale-role`,
`tailscale-asg`, …), so a stack holds one fleet.

```go
func routerFleet(
	ctx *pulumi.Context,
	provider *aws.Provider,
	policy pulumi.Resource, // the tailnet.NewACL resource
	vpcID pulumi.IDOutput,
	publicSubnets []pulumi.IDOutput,
) error {
	key, err := tailnet.NewRouterKey(ctx,
		"example-router-"+tailnet.RotationSuffix(time.Now()),
		tailnet.RouterKeyArgs{Tag: "tag:example-router"},
		pulumi.DependsOn([]pulumi.Resource{policy}))
	if err != nil {
		return err
	}

	// The caller stores the key; the fleet reads it at boot. SecureString
	// under the default aws/ssm key: the router role may decrypt nothing else.
	const keyPath = "/example/tailscale/auth-key"
	if _, err := ssm.NewParameter(ctx, "example-router-auth-key", &ssm.ParameterArgs{
		Name:  pulumi.String(keyPath),
		Type:  pulumi.String("SecureString"),
		Value: key.Key,
	}, pulumi.Provider(provider)); err != nil {
		return err
	}

	_, err = awsrouter.CreateTailscaleInstance(ctx, slog.Default(), provider, awsrouter.TailscaleInstanceConfig{
		Environment:    "example",
		Region:         "eu-example-1",
		VPCID:          vpcID,
		RouterSubnets:  publicSubnets,
		VPCCIDRs:       []string{"10.0.0.0/16"},
		Desired:        2,
		WarmPool:       true,
		Tailnet:        "example",
		SSMAuthKeyPath: keyPath,
		// The truvity/tailscale release this router's bootstrap
		// downloads router-setup.sh from — normally the version this
		// go.mod pins.
		RouterSetupVersion: "1.11.0",

		// Optional: OpenSSH user-certificate login, over the tailnet only.
		TrustedUserCAKeys: []string{
			"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA... example-user-ca", // your CA's public key
		},
		AuthorizedPrincipals: map[string][]string{
			"ec2-user": {"example-operator"},
		},

		// Optional: OIDC sign-in via opkssh, with or without the
		// certificate login above.
		OPKSSH: &awsrouter.OPKSSHConfig{
			Enabled:             true,
			ArtifactVersion:     "0.16.0",
			ArtifactURL:         "https://github.com/openpubkey/opkssh/releases/download/v0.16.0/opkssh-linux-arm64",
			ArtifactSHA256:      "...", // the release's sha256 for that binary
			SELinuxModuleURL:    "https://raw.githubusercontent.com/openpubkey/opkssh/v0.16.0/opkssh.te",
			SELinuxModuleSHA256: "...",
			Providers: []awsrouter.OPKSSHProvider{
				{Issuer: "https://access.example.com", ClientID: "opkssh", Expiration: "24h"},
			},
			AuthorizedIdentities: []awsrouter.OPKSSHAuthID{
				{User: "ec2-user", Group: "ssh-admins", Issuer: "https://access.example.com"},
			},
		},

		// Optional: SSH host-certificate renewal via truvity/openbao's
		// cmd/openbao-hostcert.
		HostCert: &awsrouter.HostCertConfig{
			Enabled:         true,
			ArtifactVersion: "0.13.0",
			ArtifactSHA256:  map[string]string{"arm64": "..."}, // that release's sha256 for openbao-hostcert_0.13.0_linux_arm64.tar.gz
			Address:         "https://openbao.example.internal",
			Namespace:       "example",
			AuthMount:       "aws",
			AuthRole:        "router-host",
			ServerIDHeader:  "example-openbao-aws-host",
			SSHMount:        "ssh-host",
			SSHRole:         "router",
			PrincipalPatterns: []string{
				"ip-10-0-*.tailnet.example.ts.net", // this fleet's own VPC CIDR, never the whole tailnet
			},
		},
	})

	return err
}
```

(Imports: `log/slog`, `time`, `github.com/pulumi/pulumi-aws/sdk/v7/go/aws`,
`.../aws/ssm`, `github.com/pulumi/pulumi/sdk/v3/go/pulumi`, and this module's
`pkg/awsrouter` and `pkg/tailnet`.)

### `TailscaleInstanceConfig`

| Field | Default | Notes |
|---|---|---|
| `Environment` | *required* | first part of every AWS name; the `Environment` tag |
| `Tailnet` | *required* | the tailnet's slug, last part of every AWS name, so two tailnets' fleets can share a VPC and an account |
| `Region` | *required* | composes the IAM ARNs and the user data's `--region`; must be the provider's region |
| `VPCID` | *required* | the security group's VPC |
| `RouterSubnets` | *required* | the ASG's subnets; public, because each router gets a public address for direct WireGuard |
| `VPCCIDRs` | *required* | advertised with `--advertise-routes`, comma-joined |
| `SSMAuthKeyPath` | *required* | the SSM parameter holding the auth key, read at boot; a SecureString under the default `aws/ssm` key |
| `Min` | `1` | below 1 becomes 1 |
| `Desired` | `1` | below 1 becomes 1 |
| `Max` | `Desired + 1` | used when it is at least `Desired + 1`; below that it becomes `Desired + 1`, because a refresh launches a replacement router before it ends the old one and needs room for one more |
| `WarmPool` | `false` | a warm pool of stopped instances, `Desired` of them, capped at `Max`; an instance that starts out of the pool joins the tailnet again before it goes into service |
| `PermissionsBoundaryName` | `""` (none) | the name of an IAM policy in the fleet's own account, attached as the role's permissions boundary |
| `TrustedUserCAKeys` | empty (off) | OpenSSH user-CA public keys, one `authorized_keys`-format line each, written to `/etc/ssh/trusted-user-ca-keys.pub`. Requires `AuthorizedPrincipals`. Empty with `OPKSSH` set: no CA trusted, the same SSH lockdown |
| `AuthorizedPrincipals` | empty (off) | login user → the certificate principals that may log in as it, written to `/etc/ssh/authorized_principals/<user>`. Requires `TrustedUserCAKeys` |
| `OPKSSH` | `nil` (off) | optional OIDC sign-in via [opkssh](https://github.com/openpubkey/opkssh), with or without `TrustedUserCAKeys`/`AuthorizedPrincipals` — see `OPKSSHConfig` below |
| `HostCert` | `nil` (off) | optional SSH host-certificate renewal via [truvity/openbao](https://github.com/truvity/openbao)'s `cmd/openbao-hostcert`, additive to everything above — see `HostCertConfig` below |
| `RouterSetupVersion` | *required* | `"X.Y.Z"` (no leading `v`) — the truvity/tailscale release the bootstrap downloads `router-setup.sh` from; normally the version this `go.mod` pins |
| `RootVolume` | 8 GiB `gp3` | `RootVolumeConfig{SizeGiB, Type}`: the root EBS volume, on the image's own root device name, always encrypted (the account's default EBS key) and deleted with the instance. `SizeGiB` 0 is 8, otherwise at least 8 (the standard AL2023 image's own snapshot size); `Type` empty is `gp3`, otherwise `gp3` or `gp2` |
| `Image` | kernel 6.18 | `ImageConfig{Kernel}`: the kernel line of the standard AL2023 arm64 image (see "The image lookup" below). `Kernel` empty is `DefaultImageKernel` (6.18), otherwise `<major>.<minor>`, such as `6.12`; a wildcard is refused. The family itself is not an input: never a minimal image |
| `AcceptRoutes` | empty (off) | tailnet ranges the VPC reaches through the router; see "Accepted routes" below. `DeployFleet` fills it, with the two fields after it, from `FleetArgs.AcceptRoutes` |
| `RouteTableIDs` | empty | the VPC route tables whose routes to `AcceptRoutes` the routers point at themselves. Required with `AcceptRoutes`, refused without |
| `LocalCIDRs` | empty | the fleet's own space (VPC CIDR and extras): the sources masqueraded toward `AcceptRoutes`, kept on the VPC in the main routing table |
| `Metrics` | `nil` (off) | serves the router's own metrics with node_exporter to a scraper in its VPC — see `MetricsConfig` below. `DeployFleet` takes it from `FleetArgs.Metrics` |

### `OPKSSHConfig`

`nil`, or `Enabled: false`, is the default: opkssh is off and the user data
is byte-for-byte what it would be without this input. Set `Enabled: true`
once every other field is populated, so a caller can stage the rollout
ahead of flipping the one field that turns it on.

| Field | Notes |
|---|---|
| `Enabled` | off by default |
| `ArtifactVersion` | the opkssh release, e.g. `"0.16.0"` — recorded in `/var/log/opkssh.log`'s install line |
| `ArtifactURL`, `ArtifactSHA256` | the opkssh binary for this fleet's AMI architecture (AL2023 ARM64 — this package is ARM64-only, see "The image lookup" below); a sha256 mismatch aborts the install |
| `SELinuxModuleURL`, `SELinuxModuleSHA256` | `opkssh.te` at the same tag — AL2023 runs SELinux enforcing and this module ships in neither the binary nor the rpm |
| `Providers` | `[]OPKSSHProvider{Issuer, ClientID, Expiration}` — one `/etc/opk/providers` line each, in order. `Issuer` must be an absolute `https://` URL; `ClientID` and `Expiration` must be plain tokens (no whitespace or shell metacharacters); `Expiration` must be one of opkssh's own policies (`12h`, `24h`, `48h`, `1week`, `oidc`, `oidc-refreshed`) |
| `AuthorizedIdentities` | `[]OPKSSHAuthID{User, Group, Issuer}` — one `/etc/opk/auth_id` line each, in order, admitting `User` to sign in as `oidc:groups:Group` when `Issuer` signed the ID token. `User` must be a plain login name and not `root`; `Group` must be a plain token (no whitespace or shell metacharacters — refused outright, never escaped); `Issuer` must be one of `Providers`' issuers |

### `HostCertConfig`

`nil`, or `Enabled: false`, is the default: host-certificate renewal is off
and the user data is byte-for-byte what it would be without this input. Set
`Enabled: true` once every other field is populated, the same staged-rollout
convention `OPKSSHConfig` takes.

| Field | Notes |
|---|---|
| `Enabled` | off by default |
| `ArtifactVersion` | the truvity/openbao release, e.g. `"0.13.0"` (no leading `v`) — the same shape `RouterSetupVersion` takes |
| `ArtifactSHA256` | `map[string]string`, keyed by `GOARCH` (`"arm64"`, ...) — the `openbao-hostcert_<version>_linux_<arch>.tar.gz` archive's sha256. This package deploys `arm64` only (see "The image lookup" above), so only that key is ever read; a missing or malformed entry for it is refused |
| `Address` | the OpenBAO server's URL — an absolute `https://` URL with no trailing slash |
| `CABundle` | a PEM certificate bundle to trust beyond AL2023's OS roots; empty is the OS trust store alone. When set, must parse as a real PEM certificate |
| `Namespace` | the OpenBAO namespace the AWS IAM login and the sign call are both made in; empty is root |
| `AuthMount`, `AuthRole` | the AWS IAM auth mount's path and the role this router's instance role ARN is bound to (server-side, not this package's business — these only have to match it) |
| `ServerIDHeader` | the mount's pinned `iam_server_id_header_value`, exactly |
| `SSHMount`, `SSHRole` | the SSH host-CA mount and role the certificate is signed with |
| `PrincipalPatterns` | `[]string`, `path.Match` globs — `openbao-hostcert`'s own `--principal-pattern`, refusing to even request a principal outside them (defense in depth: OpenBAO's SSH secrets engine cannot restrict a host role's domain by CIDR or glob — see [safety.md](safety.md#host-certificate-renewal-the-principal-pattern-is-the-real-boundary)). Required; a pattern may not be empty or a bare `"*"` |

Every field is a plain token (no whitespace or shell metacharacters — refused
outright, never escaped), the same discipline `OPKSSHConfig`'s tokens take.

### `MetricsConfig`

`nil`, or `Enabled: false`, is the default: the router serves no metrics, and
the security group, the instance tags and the user data are byte-for-byte what
they would be without this input. Set `Enabled: true` once every other field
is populated, the same staged-rollout convention `OPKSSHConfig` takes.

A control-plane view (`cmd/api-exporter`) sees a router from outside: online,
routes approved, key expiry. `Metrics` adds what only the router knows:
tailscaled's health warnings, its dropped packets by reason and its traffic
(its [user metrics](https://tailscale.com/kb/1482/client-metrics)), and the
instance's CPU, memory, disk and network. `router-setup.sh` installs the
pinned [Prometheus node_exporter](https://github.com/prometheus/node_exporter)
release, verified against its sha256 (a mismatch installs nothing, and the
router comes up without metrics). node_exporter runs as its own user under
systemd, hardened, with a 64 MB memory cap, and listens on the instance's
private VPC address and `Port` only, never on `tailscale0`; without that
address from the instance metadata it is not started. A timer writes
`tailscale metrics write` into its textfile directory every 30 seconds;
tailscaled's own debug listener stays off.

The router holds no credential and pushes nothing. The security group gains
one rule, TCP `Port` from `SourceCIDRs`, and the router's firewall admits the
port from the same ranges alone. A scraper in those ranges finds the routers
by EC2 discovery on two instance tags the launch template sets with
`Metrics`: `Tailnet` (the fleet's tailnet, `TagTailnet`) and
`TailscaleMetricsPort` (the port, `TagMetricsPort`). A router's name on the
tailnet is its AWS-assigned host name, so the first label of the instance's
private DNS name is the `hostname` a control-plane view reports for it.

| Field | Notes |
|---|---|
| `Enabled` | off by default |
| `NodeExporterVersion` | the node_exporter release, `"X.Y.Z"` (no leading `v`); the router downloads `node_exporter-X.Y.Z.linux-arm64.tar.gz` from its GitHub release (`NodeExporterURL`) |
| `NodeExporterSHA256` | that archive's sha256, lowercase hex, as the release's `sha256sums.txt` lists it |
| `Port` | the TCP port, 1024 to 65535 and not WireGuard's; `0` is `DefaultMetricsPort`, 9100 |
| `SourceCIDRs` | the IPv4 ranges that may scrape, at least one; `0.0.0.0/0` is refused |

The archive is about 12 MB and is downloaded at every boot into
`/var/tmp`, then removed; the binary stays in `/usr/local/bin/node_exporter`.

The result, `*TailscaleInstanceResult`, carries `SecurityGroupID`,
`InstanceProfileID`, `LaunchTemplateID` and `ASGID`.

### What it creates

All of it is one [`github.com/truvity/asg`](https://github.com/truvity/asg)
box (`asg.New`), declared with the logical and physical names the fleet had
before it used the library, so a stack that moves to it replaces nothing.

| Resource | Shape |
|---|---|
| security group | ingress UDP 41641 (WireGuard) from anywhere, egress everything; **no TCP port**, except `Metrics`' port from its `SourceCIDRs` (see `MetricsConfig`) |
| IAM role and instance profile | trusted by EC2; three inline policies and nothing else: `ssm:GetParameter(s)` on the one `SSMAuthKeyPath` parameter; `kms:Decrypt` on keys aliased `alias/aws/ssm`; `autoscaling:CompleteLifecycleAction` on its own ASG. No EC2 permission and no managed policy. `AcceptRoutes` adds `accept-routes`; `Metrics` adds nothing |
| launch template | the newest Amazon Linux 2023 arm64 image (see below), `t4g.micro`, the `RootVolume` root EBS volume (8 GiB `gp3`, encrypted, by default), a public address, IMDSv2 required with hop limit 2, the cloud-init user data; each change is a new default version |
| auto-scaling group | the sizes above; a rolling instance refresh on every launch-template change that launches the replacement first (minimum healthy 100%, maximum healthy 200%, a 300-second warm-up), so a VPC never loses its last router; optional warm pool (`Stopped`) |
| lifecycle hook | `<name>-launch` on launch: a router is in service only after it has joined; no signal in 900 seconds abandons it |

### Accepted routes

`FleetArgs.AcceptRoutes` (empty by default) lets the VPC reach ranges that
other routers advertise on the tailnet, through this fleet. Each range is a
canonical IPv4 CIDR outside `VPCCIDR` and `ExtraCIDRs`, and no two overlap.
With it set, `DeployFleet`:

- looks up the VPC's route tables by the network tags (`Environment`,
  `ManagedBy`) and a running router of the fleet, by its Auto Scaling group
  tag. A fleet with no running router is refused: deploy it without
  `AcceptRoutes` first;
- creates one route per route table and range, to that router's network
  interface, and ignores later changes to the target: the routers own it;
- adds a fourth inline policy to the role, `accept-routes`:
  `ec2:ModifyInstanceAttribute` on instances tagged with the fleet's own
  Auto Scaling group (the instance resource only, so no change of security
  groups), `ec2:ReplaceRoute` on exactly the route tables it found, and
  `ec2:DescribeRouteTables` (no resource-level permissions). EC2 has no
  condition key for a route's destination, so the role can replace any
  route in those tables;
- adds a second inbound rule to the routers' security group,
  `tailscale-sg-ingress-accepted-routes`: every protocol from `VPCCIDR` and
  `ExtraCIDRs`. The group judges traffic a route table sends to the router's
  network interface as inbound, whatever its destination, so without it the
  VPC's traffic to the ranges is dropped. The router's firewall and the
  tailnet's policy narrow it;
- renders `ACCEPT_ROUTES`, `ROUTE_TABLE_IDS` and `LOCAL_CIDRS` into
  `router.env`.

On the router, `router-setup.sh`:

- runs `tailscale up` with `--accept-routes`, and a node is ready only once
  its preferences accept routes (`RouteAll`);
- adds the firewalld policy `vpc-to-tailnet`, from the `public` zone to
  `trusted`, which accepts what `LOCAL_CIDRS` send to `ACCEPT_ROUTES` and
  nothing else, and the policy `vpc-to-tailnet-nat`, from `ANY` to
  `trusted`, which masquerades the same traffic. The far side sees the
  router's tailnet address and needs no route back; without the masquerade
  it would drop the traffic, as a peer's allowed IPs are its tailnet address
  only. The masquerade has a policy of its own because firewalld refuses
  masquerade in a policy whose ingress zone has interfaces. If firewalld
  refuses any of these rules, the setup stops and removes the join script,
  so the router never completes its lifecycle action and is abandoned;
- clamps the MSS of every TCP connection forwarded through `tailscale0`,
  both ways, to its MTU less 40, in an nftables table of its own
  (`tailscale-vpc-mss`). A host behind the router is not on the tailnet:
  it offers an MSS for its own link, the other end sends segments larger
  than `tailscale0`'s 1280, the router drops them, and its "fragmentation
  needed" may never be acted on, so a connection hangs after the
  handshake. tailscaled clamps only in its container image, not on a
  subnet router. The takeover sets the clamp before it takes a route and
  fails without it; the repair puts it back when it is gone;
- writes `tailscale-vpc-routes.sh`. Before the join completes the lifecycle
  action, `takeover` turns the source/destination check off, keeps
  `LOCAL_CIDRS` on the VPC in the main routing table (via the VPC's router),
  and, when the instance's target lifecycle state is `InService`, points
  every route to `ACCEPT_ROUTES` in `ROUTE_TABLE_IDS` at itself. A failure
  fails the join pass, so a router that cannot own the routes never goes
  into service and a refresh keeps the old one. A router entering the warm
  pool takes no route. The `LOCAL_CIDRS` routes matter because tailscaled
  looks up the main table with the default route suppressed before its own
  table: without them, a tailnet that advertised the VPC's own range would
  take the VPC's traffic;
- runs `tailscale-vpc-routes.sh repair` every minute (a systemd timer) on a
  router in service whose takeover succeeded this boot: it points at itself
  only the routes that are blackholes, those whose router is gone.

With several routers, the last one into service owns the routes; the others
take over when it is gone. Removing `AcceptRoutes` deletes the routes and
the policy, and the next refresh launches routers without the rest.

### The image lookup

The launch template's image is resolved on every preview and update: owner
`amazon`, architecture `arm64`, name
`al2023-ami-2023.*-kernel-<Image.Kernel>-arm64`, state `available`, most
recent. That is Amazon's standard Amazon Linux 2023 image only: the minimal
(`al2023-ami-minimal-…`) and ECS-optimized (`al2023-ami-ecs-…`) images never
match. The family is fixed in code; the kernel line is `Image.Kernel`
(default `DefaultImageKernel`, 6.18). When Amazon publishes a newer image that
matches, the next update writes a new launch-template version, and the
instance refresh replaces every router, one after another. Running routers
between updates patch themselves (below). See
[safety.md](safety.md#the-image-follows-the-newest-match) for what the name
pattern matched before v1.18.0.

### The user data: a small bootstrap, plus a downloaded script

The cloud-init user data (`pkg/awsrouter/testdata/userdata-default.yaml`) is
deliberately small. It:

- installs the packages `router-setup.sh` needs (chrony, audit,
  dnf-automatic, dnf-utils, firewalld, a few diagnostic tools, and
  `checkpolicy` when `OPKSSH` is set). It sets up no swap file: that is
  `router-setup.sh`'s, below;
- writes this router's own small values and feature flags to
  `/etc/tailscale-router/router.env`, plus — only when set —
  `TrustedUserCAKeys`/`AuthorizedPrincipals`, `OPKSSH`'s providers/auth_id
  lines, or `HostCert`'s CA bundle, as small literal files alongside it;
- downloads `router-setup.sh` from a URL keyed by `RouterSetupVersion`,
  checks it against a pinned sha256, and runs it — fail closed: a
  download failure or a checksum mismatch is logged and skipped, never a
  half-verified script run as root (and never blocks the tailnet join,
  armed independently right after).

**`router-setup.sh`** (`pkg/awsrouter/router-setup.sh`) does everything the
single template used to render directly, reading `router.env` and the small
staged files instead of Go template variables — it is the SAME file for
every router of a given truvity/tailscale release, with or without the
optional features:

- a 1 GiB swap file at `/swapfile` (dnf headroom), only when the root
  filesystem has room for it and 1 GiB more; otherwise it logs
  `swap: skipped, N MiB free on /, need 2048 MiB …` and carries on. A swap
  file that fails to activate is removed and logged, never a failed setup;
- chrony (pinned to the Amazon Time Sync Service), audit (with watch rules on
  the identity and login files), persistent journald capped at 200 MB
  (`/etc/systemd/journald.conf.d/99-size-cap.conf`, `SystemMaxUse=200M`), and
  `/etc/ssh/sshd_config.d/99-hardening.conf` (`PermitRootLogin no`, always);
- a nightly job that applies updates and reboots when `needs-restarting -r`
  says so, after a random delay of up to two hours so a fleet does not
  reboot at once;
- firewalld: the primary interface in `public` with the WireGuard port and
  masquerading, `tailscale0` in `trusted`;
- `tailscale-join.sh`, run by a systemd unit and a cloud-final drop-in on
  every boot, single-flight (`flock` on `/run/tailscale-join.lock`: when both
  start at once, the second logs `another pass holds the lock` and leaves
  the join to the first): installs Tailscale from its signed repository, reads the key
  from `SSMAuthKeyPath`, runs
  `tailscale up --advertise-routes=… --accept-dns=false`, signs the first
  SSH host certificate when `HOST_CERT=true` (below) and completes the
  lifecycle action `CONTINUE`. It leaves the source/destination check at EC2's
  default (on): the router masquerades what it forwards into the VPC. A
  router with `ACCEPT_ROUTES` turns it off, and takes its routes, before it
  completes (see "Accepted routes");
  It does the same on every boot, a warm-pool instance starting into service
  included: its ephemeral tailnet node is gone after weeks stopped, so it
  runs `tailscale up` again with the key and flags of the first boot, waits
  (at most a minute) until `tailscale status` shows the node online and its
  preferences advertise every route, and only then signs and completes. It
  retries for ten minutes, 15 seconds apart; a join that never works
  completes the action `ABANDON`, and Auto Scaling replaces the instance.
  The key is never logged. Its output goes to `/var/log/tailscale-join.log`
  and to the serial console;
- when `SSH_USER_CA=true` or `OPKSSH=true` — either login path, or both:
  the SSH login lockdown, `/etc/ssh/sshd_config.d/10-ssh-login.conf`
  (`PubkeyAuthentication yes`, `PasswordAuthentication no`,
  `KbdInteractiveAuthentication no`, `AuthorizedKeysFile none`,
  `LogLevel VERBOSE`), then removes `ssh` from the `public` zone so SSH
  arrives over `tailscale0` only, and runs `sshd -t`. The lockdown belongs
  to neither path, so dropping certificate login from an opkssh router
  loosens nothing;
- when `SSH_USER_CA=true`: the CA keys, one principals file per user and
  `/etc/ssh/sshd_config.d/10-user-ca.conf` (`TrustedUserCAKeys`,
  `AuthorizedPrincipalsFile`, nothing else);
- when `OPKSSH=true`: opkssh, installed by OWN steps rather than opkssh's
  upstream `scripts/install-linux.sh` — that script's OS detection does not
  recognize Amazon Linux 2023 on any release through its own `main` branch,
  so it always fails there (see CHANGELOG.md's v1.11.0 entry). First it
  removes `ec2-instance-connect` (some AL2023 AMIs ship it pre-enabled with
  its own `AuthorizedKeysCommand`, which would otherwise silently win over
  opkssh's), then downloads the pinned opkssh binary and `opkssh.te`,
  verifying each against its configured sha256 before using it — a mismatch
  aborts, fail closed, and never touches sshd. It creates the `opksshuser`
  system account, installs the binary, compiles and loads the SELinux module
  when SELinux is enforcing, writes `/etc/opk/providers` and
  `/etc/opk/auth_id` (`root:opksshuser`, mode `0640`), and writes the
  `AuthorizedKeysCommand` sshd drop-in — but never a sudoers file; there is
  no `--no-home-policy` flag to get right, because these steps never create
  one. Only then does it run `sshd -t`: on success it reloads sshd, on
  failure — or any earlier fail-closed abort — it removes only the opkssh
  drop-in and leaves the previously running sshd, and the certificate-login
  files above (never touched by this step), exactly as they were.
  `AuthorizedKeysCommand` and `TrustedUserCAKeys` are independent sshd
  mechanisms, so opkssh works the same whether certificate login is also
  set or not;
- when `HOST_CERT=true`: downloads the pinned `openbao-hostcert` archive for
  this package's own architecture (`arm64` — see "The image lookup" above)
  and verifies it against its configured sha256 — a mismatch aborts, fail
  closed, the same as opkssh's downloads. It installs the binary at
  `/usr/local/bin/openbao-hostcert`, the systemd service and timer (their
  content lives in `router-setup.sh` itself, not a second checksummed
  download), and `/etc/openbao-hostcert/hostcert.env` (mode `0600`) with
  the mount/role/address configuration renamed from `HOST_CERT_*` to the
  `OPENBAO_HOSTCERT_*` names the binary reads — everything except the
  principal, which is never baked in at cloud-init time (an
  as-yet-unlaunched instance's eventual tailnet hostname is not knowable
  then). A small wrapper,
  `/usr/local/sbin/openbao-hostcert-run.sh`, derives it instead, fresh on
  every run, from `tailscale status --peers=false --json`
  (`--peers=false` keeps `"DNSName"` to exactly one match, so a plain
  `grep`/`sed` needs no JSON parser and no new package — AL2023 already
  has both, and `tailscale` is this package's own reason to exist), and
  execs the binary with `--principal`. Then it adds
  `/etc/ssh/sshd_config.d/70-hostcert.conf` (`HostCertificate
  /etc/ssh/ssh_host_ed25519_key-cert.pub`), runs `sshd -t`, and on success
  enables the timer — on failure, removes only this drop-in, the same
  rollback contract opkssh's own failure takes. The first certificate does
  not wait for the timer: `/usr/local/sbin/openbao-hostcert-boot.sh`, which
  `tailscale-join.sh` runs right after `tailscale up` and before the
  lifecycle action completes, runs the same wrapper with the service's
  `hostcert.env` (directly, not through `systemctl start`: the service is
  ordered after the join), so a router is InService already presenting a
  CA-signed host key. It is bounded (3 attempts of 45 seconds, 5 and 10
  seconds apart) and fail-safe: a failure logs
  `openbao-hostcert-boot: … NOT signed at boot`, sshd keeps its plain host
  key, and the script exits 0, never failing or holding up the join. The
  timer then renews: ~5 minutes after boot, then every 12 hours with up to
  10 minutes of jitter; see
  [safety.md](safety.md#host-certificate-renewal-the-principal-pattern-is-the-real-boundary)
  for why `PrincipalPatterns` — not this package, not the OpenBAO role —
  is what actually stops a certificate from being trusted for the wrong
  host.

With neither `TrustedUserCAKeys`/`AuthorizedPrincipals`, `OPKSSH`, nor
`HostCert` set, the router's effective configuration — every file sshd and
systemd actually read, and their content and mode — is unchanged from
before this split; `pkg/awsrouter/router_setup_test.go` runs
`router-setup.sh` for real (real bash, a throwaway root, no golden-string
matching) and checks exactly this.

EC2 refuses user data over 16 KiB. Before the bootstrap split, a real router
with both certificate login and opkssh configured rendered 16,120 of those
16,384 bytes; `pkg/awsrouter/userdata_test.go`'s `TestUserDataFitsEC2Limit`
checks every combination of features — `HostCert`'s own CA bundle included,
a full PEM certificate whose size is the caller's to supply, not this
package's to bound — against a 12 KiB generous limit, since almost
everything that used to count against the 16 KiB limit is now inside the
downloaded, version-pinned `router-setup.sh` instead.
