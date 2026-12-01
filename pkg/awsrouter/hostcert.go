package awsrouter

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/truvity/tailscale/pkg/hostaccess"
)

// hostCertPrincipalPatterns is HostCert.PrincipalPatterns, comma-joined
// (openbao-hostcert's own --principal-pattern env var shape). Empty when
// HostCert is off.
func (c TailscaleInstanceConfig) hostCertPrincipalPatterns() string {
	if c.HostCert == nil || !c.HostCert.Enabled {
		return ""
	}

	return strings.Join(c.HostCert.PrincipalPatterns, ",")
}

// hostCertCABundleLines splits HostCert.CABundle into lines for the
// template's range-based rendering (the same shape
// SSHUserCA.TrustedUserCAKeys already takes). nil when CABundle is
// empty or HostCert is off.
func (c TailscaleInstanceConfig) hostCertCABundleLines() []string {
	if c.HostCert == nil || !c.HostCert.Enabled || c.HostCert.CABundle == "" {
		return nil
	}

	return strings.Split(strings.TrimRight(c.HostCert.CABundle, "\n"), "\n")
}

// Host-certificate renewal: the router signs its own SSH host key with
// a short-lived certificate from an OpenBAO AWS IAM auth login,
// additive to (never instead of) the plain host key sshd already
// serves — see truvity/openbao's `cmd/openbao-hostcert`, the one
// intended consumer of this config, for the renewal's own design and
// what its own tests prove.
//
// With HostCert set, router-setup.sh's setup_hostcert (see that file):
//
//   - downloads the pinned `openbao-hostcert` archive for this
//     package's own architecture (arm64: router.go's LookupAmi never
//     resolves anything else) and refuses to install it on a checksum
//     mismatch — fail closed, the same as opkssh's artifact and
//     SELinux-module downloads;
//   - installs the binary, the systemd service and timer (their
//     content lives in router-setup.sh itself, not a second checksummed
//     download — two small, static unit files change less often than
//     this script's own release cadence and are reviewed the same way
//     every other line here is), and writes the env file the service's
//     EnvironmentFile reads (mode 0600: it carries the CA bundle path
//     and the mount/role names, nothing secret by itself, but treated
//     as such);
//   - writes a tiny wrapper the service actually execs, which derives
//     this router's OWN principal from `tailscale status --peers=false
//     --json` at EVERY run (never a value baked in at cloud-init time,
//     which cannot know what tailnet hostname a not-yet-launched
//     instance will get) and passes it as `--principal`, with no new
//     package: AL2023 already has grep/sed, and `tailscale` is this
//     package's own reason to exist;
//   - adds `HostCertificate` to sshd's config and enables the timer;
//   - writes openbao-hostcert-boot.sh, which tailscale-join.sh runs right
//     after `tailscale up` and before it completes the lifecycle action,
//     so the FIRST certificate is signed at boot rather than on the
//     timer's first tick 5-15 minutes later (the principal is the
//     tailnet name, so it cannot run before the join). Bounded and
//     fail-safe: a failure is logged, sshd keeps its plain host key, the
//     timer retries, and the join carries on.
//
// nil HostCert, or HostCert.Enabled false (the default): none of the
// above runs, and the user data renders exactly as it did before this
// input existed.

// HostCertConfig configures optional SSH host-certificate renewal. It is
// defined in pkg/hostaccess, which installs the same openbao-hostcert on
// hosts that are not routers; this is an alias, so existing callers
// compile unchanged.
type HostCertConfig = hostaccess.HostCertConfig

// HostCertMetricsConfig configures the optional push of each host-certificate
// sign result to a metrics endpoint. It takes effect only with HostCert
// enabled, and nil (the default) is off: the user data, the script's files
// and the role's policies are then exactly what they were before this input
// existed.
//
// After EVERY sign attempt (the boot one that tailscale-join.sh makes, and
// every run of openbao-hostcert.service) the router POSTs four samples in the
// Prometheus text exposition format to URL, which is VictoriaMetrics'
// `/api/v1/import/prometheus` shape (a vmauth or gateway in front of it may
// own the path):
//
//	router_hostcert_sign_success{...}                1 or 0, this attempt
//	router_hostcert_last_success_timestamp_seconds   unix time of the last
//	                                                 success (absent until one)
//	router_hostcert_expiry_timestamp_seconds         end of the certificate now
//	                                                 on disk (absent without one)
//	router_hostcert_installed_timestamp_seconds      when this instance set the
//	                                                 renewal up, the age a router
//	                                                 that never signs is held to
//
// each labelled env, tailnet, instance (the EC2 instance id) and hostname (the
// router's tailnet DNS name). The push is best-effort and never changes the
// sign step's result: a short timeout, a missing token or an unreachable
// endpoint is logged and ignored. The bearer token is read from SSM Parameter
// Store at every push, with the instance role, and is never written to disk.
type HostCertMetricsConfig struct {
	// URL is the full https URL samples are POSTed to, no trailing slash and
	// no query. The TLS certificate is verified against HostCert.CABundle
	// when set, else the OS roots. Required.
	URL string
	// TokenSSMPath is the SSM parameter holding the bearer token, an
	// absolute path ("/tailscale/<tailnet>/hostcert-metrics-token"). The
	// router's role gets read access to this one parameter. Required.
	TokenSSMPath string
}

// hostCertMetricsPathPattern is an SSM parameter path: absolute, plain tokens
// only (it lands in a sourced env file and in an IAM resource ARN).
var hostCertMetricsPathPattern = regexp.MustCompile(`^(/[A-Za-z0-9._-]+)+$`)

// hostCertMetricsURLPattern admits no shell metacharacter, quote, space or
// query: the URL is written to an env file and handed to curl.
var hostCertMetricsURLPattern = regexp.MustCompile(`^https://[A-Za-z0-9._~:/%@-]+$`)

// validateHostCertMetrics reports the first error in the metrics inputs. nil
// is always valid. It is refused without an enabled HostCert (nothing would
// be signed, so nothing would be pushed) and when the router's Environment
// or Tailnet, which become labels, is not a plain token.
func (c TailscaleInstanceConfig) validateHostCertMetrics() error {
	m := c.HostCertMetrics
	if m == nil {
		return nil
	}

	if c.HostCert == nil || !c.HostCert.Enabled {
		return errors.New("awsrouter: HostCertMetrics is set but HostCert is not enabled: no host certificate would be signed")
	}

	if err := validateHTTPSURL(m.URL); err != nil || !hostCertMetricsURLPattern.MatchString(m.URL) || strings.Contains(m.URL, "?") {
		return fmt.Errorf("awsrouter: HostCertMetrics.URL %q is not a plain https URL without a trailing slash or query", m.URL)
	}

	if !hostCertMetricsPathPattern.MatchString(m.TokenSSMPath) {
		return fmt.Errorf("awsrouter: HostCertMetrics.TokenSSMPath %q is not an absolute SSM parameter path of plain tokens", m.TokenSSMPath)
	}

	for _, f := range []struct{ name, value string }{
		{"Environment", c.Environment},
		{"Tailnet", c.Tailnet},
	} {
		if !opksshTokenPattern.MatchString(f.value) {
			return fmt.Errorf("awsrouter: HostCertMetrics needs a plain %s for its label, got %q", f.name, f.value)
		}
	}

	return nil
}

// hostCertMetricsParams is the template's view of the metrics input, or nil
// when it is off. Call validateHostCertMetrics first.
func (c TailscaleInstanceConfig) hostCertMetricsParams() *HostCertMetricsConfig {
	if c.HostCert == nil || !c.HostCert.Enabled {
		return nil
	}

	return c.HostCertMetrics
}

// hostCertArch is the one GOARCH this package ever deploys — AL2023
// ARM64: router.go's LookupAmi filters on this very architecture (and
// ImageConfig's name filter ends "-arm64"), so it admits nothing else.
// A future architecture needs a new entry here AND a new name filter,
// never one without the other.
const hostCertArch = hostaccess.HostCertArch

// principalPatternPattern is opksshTokenPattern's same conservative
// token shape, WITH path.Match's own glob metacharacters ("*", "?")
// added — permissive enough for a real hostname glob
// (`ip-10-65-*.tailnet.example.ts.net`), strict enough to keep a shell
// metacharacter or a character class (path.Match's "[...]", which this
// package's own use never needs) out of the rendered env file.
var principalPatternPattern = regexp.MustCompile(`^[A-Za-z0-9._:*?-]+$`)

// validateHostCert reports the first error in the host-certificate
// inputs. nil, or Enabled false (the default), is always valid:
// host-certificate renewal is off.
func (c TailscaleInstanceConfig) validateHostCert() error {
	h := c.HostCert
	if h == nil || !h.Enabled {
		return nil
	}

	if h.ArtifactVersion == "" {
		return errors.New("awsrouter: HostCert.ArtifactVersion is required")
	}

	if !routerSetupVersionPattern.MatchString(h.ArtifactVersion) {
		return fmt.Errorf("awsrouter: HostCert.ArtifactVersion %q is not \"X.Y.Z\"", h.ArtifactVersion)
	}

	sum, ok := h.ArtifactSHA256[hostCertArch]
	if !ok {
		return fmt.Errorf("awsrouter: HostCert.ArtifactSHA256 has no entry for %q, this package's only architecture", hostCertArch)
	}

	if !sha256HexPattern.MatchString(sum) {
		return fmt.Errorf("awsrouter: HostCert.ArtifactSHA256[%q] is not a 64-character lowercase-hex sha256 digest", hostCertArch)
	}

	if err := validateHTTPSURL(h.Address); err != nil {
		return fmt.Errorf("awsrouter: HostCert.Address: %w", err)
	}

	if h.CABundle != "" {
		block, _ := pem.Decode([]byte(h.CABundle))
		if block == nil || block.Type != "CERTIFICATE" {
			return errors.New("awsrouter: HostCert.CABundle is not a PEM certificate bundle")
		}

		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return fmt.Errorf("awsrouter: HostCert.CABundle: %w", err)
		}
	}

	for _, f := range []struct{ name, value string }{
		{"AuthMount", h.AuthMount},
		{"AuthRole", h.AuthRole},
		{"ServerIDHeader", h.ServerIDHeader},
		{"SSHMount", h.SSHMount},
		{"SSHRole", h.SSHRole},
	} {
		if f.value == "" {
			return fmt.Errorf("awsrouter: HostCert.%s is required", f.name)
		}

		if !opksshTokenPattern.MatchString(f.value) {
			return fmt.Errorf("awsrouter: HostCert.%s %q is not a plain token", f.name, f.value)
		}
	}

	if h.Namespace != "" && !opksshTokenPattern.MatchString(h.Namespace) {
		return fmt.Errorf("awsrouter: HostCert.Namespace %q is not a plain token", h.Namespace)
	}

	if len(h.PrincipalPatterns) == 0 {
		return errors.New("awsrouter: HostCert.PrincipalPatterns is empty — openbao-hostcert would refuse to request any principal at all")
	}

	for i, p := range h.PrincipalPatterns {
		switch {
		case p == "":
			return fmt.Errorf("awsrouter: HostCert.PrincipalPatterns[%d] is empty", i)
		case p == "*":
			return fmt.Errorf("awsrouter: HostCert.PrincipalPatterns[%d] is a bare \"*\", which matches anything — name the domain it should stay under", i)
		case !principalPatternPattern.MatchString(p):
			return fmt.Errorf("awsrouter: HostCert.PrincipalPatterns[%d] %q is not a plain glob token", i, p)
		}
	}

	return nil
}

// validateHTTPSURL requires an absolute https URL with no trailing
// slash — composed directly into openbao-hostcert's --address, which
// refuses exactly that shape itself (see its own checkInputs-equivalent).
func validateHTTPSURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("%q is not an https URL", raw)
	}

	if strings.HasSuffix(raw, "/") {
		return fmt.Errorf("%q has a trailing slash", raw)
	}

	return nil
}

// hostCertParams returns the template's view of the HostCert input, or
// nil when it is off. Call validateHostCert first.
func (c TailscaleInstanceConfig) hostCertParams() *HostCertConfig {
	if c.HostCert == nil || !c.HostCert.Enabled {
		return nil
	}

	return c.HostCert
}

// hostCertArtifactSHA256 is HostCert.ArtifactSHA256[hostCertArch] —
// validateHostCert has already confirmed it exists and is well-formed.
func (c TailscaleInstanceConfig) hostCertArtifactSHA256() string {
	if c.HostCert == nil {
		return ""
	}

	return c.HostCert.ArtifactSHA256[hostCertArch]
}
