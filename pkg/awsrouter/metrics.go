package awsrouter

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/truvity/asg"
)

// Metrics: the router's own view of itself, served for a scraper in its VPC.
//
// A control-plane view (the Tailscale API: is the device online, are its
// routes approved, when does its key expire) sees a router from outside.
// It cannot see what only the router knows: tailscaled's health warnings
// ("IP forwarding is off" among them), the packets it drops and why, its
// traffic, and the instance's CPU, memory and disk. With Metrics set,
// router-setup.sh's setup_metrics (see that file):
//
//   - downloads the pinned Prometheus node_exporter release for arm64,
//     verifies the archive against NodeExporterSHA256 before using it
//     (fail closed: no metrics, the router itself is unaffected), and runs
//     it as its own system user under systemd, hardened, with a memory cap;
//   - listens on the instance's private VPC address and MetricsPort only,
//     never on tailscale0, and the firewall admits that port from
//     SourceCIDRs alone;
//   - writes tailscaled's user metrics (`tailscale metrics write`) into
//     node_exporter's textfile directory every 30 seconds. tailscaled's
//     debug listener stays off: it also serves pprof and peer details.
//
// The router holds no credential and pushes nothing: a scraper in
// SourceCIDRs (a cluster's metrics agent) finds the routers by EC2
// discovery, on the instance tags TagTailnet ("Tailnet", the same key a
// fleet's own subnets carry) and TagMetricsPort, and scrapes
// them. The router's name on the tailnet is its AWS-assigned one, so the
// first label of the instance's private DNS name joins a control-plane view
// of the same device.
//
// nil Metrics, or Metrics.Enabled false (the default): none of the above
// runs, the security group, tags and role are unchanged and the user data
// renders exactly as it did before this input existed.

// MetricsConfig configures the router's metrics endpoint. A caller can fill
// in every field ahead of a rollout and flip Enabled later.
type MetricsConfig struct {
	Enabled bool

	// NodeExporterVersion is the Prometheus node_exporter release, "X.Y.Z"
	// with no leading "v". The router downloads
	// https://github.com/prometheus/node_exporter/releases/download/vX.Y.Z/node_exporter-X.Y.Z.linux-arm64.tar.gz.
	NodeExporterVersion string
	// NodeExporterSHA256 is that archive's sha256, lowercase hex, as the
	// release's sha256sums.txt lists it.
	NodeExporterSHA256 string

	// Port is the TCP port node_exporter listens on. 0 means
	// DefaultMetricsPort.
	Port int

	// SourceCIDRs are the IPv4 ranges that may scrape the router: the
	// security group and the router's firewall admit Port from them alone.
	// At least one; never 0.0.0.0/0.
	SourceCIDRs []string
}

const (
	// DefaultMetricsPort is node_exporter's own default port.
	DefaultMetricsPort = 9100

	// TagMetricsPort is the instance tag that carries MetricsConfig.Port,
	// set only with Metrics: a scraper's EC2 discovery selects the routers
	// to scrape by it and reads the port from it.
	TagMetricsPort = "TailscaleMetricsPort"
)

// NodeExporterArchive is the release asset a router downloads for version:
// routers are always arm64 (router.go's image lookup).
func NodeExporterArchive(version string) string {
	return fmt.Sprintf("node_exporter-%s.linux-%s.tar.gz", version, hostCertArch)
}

// NodeExporterURL is where a router downloads node_exporter version from.
func NodeExporterURL(version string) string {
	return fmt.Sprintf("https://github.com/prometheus/node_exporter/releases/download/v%s/%s", version, NodeExporterArchive(version))
}

// metricsOn reports whether the metrics endpoint is configured and enabled.
func (c TailscaleInstanceConfig) metricsOn() bool {
	return c.Metrics != nil && c.Metrics.Enabled
}

// port is Port with its default applied.
func (m MetricsConfig) port() int {
	if m.Port == 0 {
		return DefaultMetricsPort
	}

	return m.Port
}

// validateMetrics reports the first error in the Metrics input. nil, or
// Enabled false, is always valid.
func (c TailscaleInstanceConfig) validateMetrics() error {
	if !c.metricsOn() {
		return nil
	}

	m := c.Metrics

	if !routerSetupVersionPattern.MatchString(m.NodeExporterVersion) {
		return fmt.Errorf("awsrouter: Metrics.NodeExporterVersion %q is not X.Y.Z", m.NodeExporterVersion)
	}

	if !sha256HexPattern.MatchString(m.NodeExporterSHA256) {
		return errors.New("awsrouter: Metrics.NodeExporterSHA256 is not a 64-character lowercase-hex sha256 digest")
	}

	if p := m.port(); p < 1024 || p > 65535 || p == wireGuardPort {
		return fmt.Errorf("awsrouter: Metrics.Port %d is not an unprivileged TCP port other than WireGuard's", p)
	}

	if len(m.SourceCIDRs) == 0 {
		return errors.New("awsrouter: Metrics.SourceCIDRs is empty: name the ranges that may scrape the router")
	}

	for _, s := range m.SourceCIDRs {
		p, err := netip.ParsePrefix(s)
		if err != nil || !p.Addr().Is4() || p != p.Masked() {
			return fmt.Errorf("awsrouter: Metrics.SourceCIDRs entry %q is not an IPv4 network in CIDR form", s)
		}

		if p.Bits() == 0 {
			return fmt.Errorf("awsrouter: Metrics.SourceCIDRs entry %q opens the port to everyone", s)
		}
	}

	return nil
}

// metricsParams is the template's view of the Metrics input.
type metricsParams struct {
	NodeExporterVersion string
	NodeExporterSHA256  string
	Port                int
	SourceCIDRs         string // comma-separated
}

// metricsParams returns the template's view of the Metrics input, or nil
// when it is off. Call validateMetrics first.
func (c TailscaleInstanceConfig) metricsParams() *metricsParams {
	if !c.metricsOn() {
		return nil
	}

	return &metricsParams{
		NodeExporterVersion: c.Metrics.NodeExporterVersion,
		NodeExporterSHA256:  c.Metrics.NodeExporterSHA256,
		Port:                c.Metrics.port(),
		SourceCIDRs:         strings.Join(c.Metrics.SourceCIDRs, ","),
	}
}

// metricsTags are the instance tags a scraper's discovery reads, or nil
// without Metrics.
func (c TailscaleInstanceConfig) metricsTags() map[string]string {
	if !c.metricsOn() {
		return nil
	}

	return map[string]string{
		TagTailnet:     c.Tailnet,
		TagMetricsPort: fmt.Sprint(c.Metrics.port()),
	}
}

// metricsIngressRule is the security group's rule for the metrics port, or
// nil without Metrics.
func (c TailscaleInstanceConfig) metricsIngressRule() *asg.Rule {
	if !c.metricsOn() {
		return nil
	}

	p := c.Metrics.port()

	return &asg.Rule{
		Description: "Router metrics (node_exporter) for the scraper",
		Protocol:    "tcp",
		FromPort:    p,
		ToPort:      p,
		CIDRs:       slices.Clone(c.Metrics.SourceCIDRs),
	}
}
