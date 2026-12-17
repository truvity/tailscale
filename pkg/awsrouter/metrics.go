package awsrouter

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/truvity/asg"
)

// Metrics: the router's own view of itself, pushed into a metrics store.
//
// A control-plane view (the Tailscale API: is the device online, are its
// routes approved, when does its key expire) sees a router from outside.
// It cannot see what only the router knows: tailscaled's health warnings
// ("IP forwarding is off" among them), the packets it drops and why, its
// traffic, and the instance's CPU, memory and disk. With Metrics set,
// router-setup.sh's setup_metrics (see that file):
//
//   - downloads the pinned Grafana Alloy release for arm64, verifies the
//     archive against AlloySHA256 before using it (fail closed: no
//     metrics, the router itself is unaffected), and runs it as its own
//     system user under systemd, its UI on 127.0.0.1 only, with a Go
//     memory limit and a systemd memory cap;
//   - writes tailscaled's user metrics (`tailscale metrics write`) into
//     a textfile directory every 30 seconds, which Alloy's built-in node
//     exporter reads beside the host's own metrics. tailscaled's debug
//     listener stays off: it also serves pprof and peer details;
//   - reads the write token from the SSM parameter TokenSSMPath with the
//     router's role into a file only Alloy can read, at boot and hourly,
//     so a rotated token needs no new router;
//   - pushes by Prometheus remote write to URL, with the token as a bearer
//     and, when CABundle is set, that CA as the only trust. Alloy's
//     write-ahead log holds the samples while the endpoint is down.
//
// Every series carries the labels tailnet, hostname (the device's name on
// the tailnet, so it joins a control-plane view of the same device),
// instance_id and availability_zone. Nothing listens for it: the router
// opens no port, and the security group is unchanged.
//
// nil Metrics, or Metrics.Enabled false (the default): none of the above
// runs, the role gains nothing and the user data renders exactly as it
// did before this input existed.

// MetricsConfig configures the router's metrics push. A caller can fill in
// every field ahead of a rollout and flip Enabled later.
type MetricsConfig struct {
	Enabled bool

	// AlloyVersion is the Grafana Alloy release, "X.Y.Z" with no leading
	// "v". The router downloads
	// https://github.com/grafana/alloy/releases/download/vX.Y.Z/alloy-linux-arm64.zip.
	AlloyVersion string
	// AlloySHA256 is that archive's sha256, lowercase hex, as the
	// release's SHA256SUMS lists it.
	AlloySHA256 string

	// URL is the Prometheus remote write endpoint, https.
	URL string
	// TokenSSMPath is the SecureString parameter, in the fleet's own
	// account and region, that holds the bearer token for URL.
	TokenSSMPath string
	// TokenKMSKeyAlias is the alias of the KMS key the parameter is
	// encrypted with, without "alias/" (e.g. "internal/data"). The role
	// may decrypt with that key only. Empty means "aws/ssm".
	TokenKMSKeyAlias string

	// CABundle is the PEM bundle the endpoint's certificate chains to,
	// when it is not a public CA. Empty: the system's trust store.
	CABundle string
}

const (
	// alloyArchive is the release asset a router downloads: routers are
	// always arm64 (router.go's image lookup).
	alloyArchive = "alloy-linux-" + hostCertArch + ".zip"
	// metricsPolicyName is the role's inline policy with Metrics.
	metricsPolicyName = "metrics-token"
)

// AlloyURL is where a router downloads Alloy version from.
func AlloyURL(version string) string {
	return fmt.Sprintf("https://github.com/grafana/alloy/releases/download/v%s/%s", version, alloyArchive)
}

var (
	// ssmParameterPathPattern is an absolute SSM parameter name: it lands
	// in the user data, a shell variable and a policy ARN, so nothing but
	// path characters.
	ssmParameterPathPattern = regexp.MustCompile(`^(/[A-Za-z0-9_.-]+)+$`)
	// kmsAliasPattern is a KMS alias name without its "alias/" prefix.
	kmsAliasPattern = regexp.MustCompile(`^[A-Za-z0-9/_-]+$`)
)

// metricsOn reports whether the metrics push is configured and enabled.
func (c TailscaleInstanceConfig) metricsOn() bool {
	return c.Metrics != nil && c.Metrics.Enabled
}

// validateMetrics reports the first error in the Metrics input. nil, or
// Enabled false, is always valid.
func (c TailscaleInstanceConfig) validateMetrics() error {
	if !c.metricsOn() {
		return nil
	}

	m := c.Metrics

	if !routerSetupVersionPattern.MatchString(m.AlloyVersion) {
		return fmt.Errorf("awsrouter: Metrics.AlloyVersion %q is not X.Y.Z", m.AlloyVersion)
	}

	if !sha256HexPattern.MatchString(m.AlloySHA256) {
		return errors.New("awsrouter: Metrics.AlloySHA256 is not a 64-character lowercase-hex sha256 digest")
	}

	u, err := url.Parse(m.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" || strings.ContainsAny(m.URL, "\"'`$\\ ") {
		return fmt.Errorf("awsrouter: Metrics.URL %q is not a plain https URL", m.URL)
	}

	if !ssmParameterPathPattern.MatchString(m.TokenSSMPath) {
		return fmt.Errorf("awsrouter: Metrics.TokenSSMPath %q is not an absolute SSM parameter name", m.TokenSSMPath)
	}

	if m.TokenKMSKeyAlias != "" && (!kmsAliasPattern.MatchString(m.TokenKMSKeyAlias) || strings.HasPrefix(m.TokenKMSKeyAlias, "alias/")) {
		return fmt.Errorf("awsrouter: Metrics.TokenKMSKeyAlias %q is not a KMS alias name without \"alias/\"", m.TokenKMSKeyAlias)
	}

	if m.CABundle != "" && !strings.Contains(m.CABundle, "-----BEGIN CERTIFICATE-----") {
		return errors.New("awsrouter: Metrics.CABundle is not a PEM certificate bundle")
	}

	return nil
}

// metricsParams returns the template's view of the Metrics input, or nil
// when it is off. Call validateMetrics first.
func (c TailscaleInstanceConfig) metricsParams() *MetricsConfig {
	if !c.metricsOn() {
		return nil
	}

	return c.Metrics
}

// metricsCABundleLines is Metrics.CABundle split into lines for the
// template, or nil when there is none.
func (c TailscaleInstanceConfig) metricsCABundleLines() []string {
	if !c.metricsOn() || strings.TrimSpace(c.Metrics.CABundle) == "" {
		return nil
	}

	return strings.Split(strings.TrimSpace(c.Metrics.CABundle), "\n")
}

// tokenKMSKeyAlias is TokenKMSKeyAlias with its default applied.
func (m MetricsConfig) tokenKMSKeyAlias() string {
	if m.TokenKMSKeyAlias == "" {
		return "aws/ssm"
	}

	return m.TokenKMSKeyAlias
}

// metricsPolicy is the router role's metrics-token inline policy, or nil
// without Metrics: read the one token parameter, and decrypt it with its key
// alone.
func metricsPolicy(config TailscaleInstanceConfig, accountID string) (*asg.InlinePolicy, error) {
	if !config.metricsOn() {
		return nil, nil
	}

	b, err := json.Marshal(map[string]any{
		iamKeyVersion: iamVersion,
		iamStatement: []map[string]any{
			{
				"Sid":       "ReadMetricsToken",
				iamEffect:   iamAllow,
				iamAction:   []string{"ssm:GetParameter"},
				iamResource: fmt.Sprintf("arn:aws:ssm:%s:%s:parameter%s", config.Region, accountID, config.Metrics.TokenSSMPath),
			},
			{
				"Sid":       "DecryptMetricsToken",
				iamEffect:   iamAllow,
				iamAction:   []string{"kms:Decrypt"},
				iamResource: fmt.Sprintf("arn:aws:kms:%s:%s:key/*", config.Region, accountID),
				"Condition": map[string]any{
					"ForAnyValue:StringEquals": map[string]any{
						"kms:ResourceAliases": "alias/" + config.Metrics.tokenKMSKeyAlias(),
					},
				},
			},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("marshal the metrics-token policy: %w", err)
	}

	policy := string(b)

	return &asg.InlinePolicy{
		Name:   metricsPolicyName,
		Policy: func(asg.PolicyContext) (string, error) { return policy, nil },
	}, nil
}
