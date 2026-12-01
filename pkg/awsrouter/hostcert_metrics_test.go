package awsrouter

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/truvity/asg"
)

// The sign-result push (HostCertMetrics): the config's validation, what the
// bootstrap stages, the role's one extra read, and — running the script
// router-setup.sh writes, for real, with stubs for curl, aws, tailscale and
// ssh-keygen — what a push sends and that it can never fail its caller.

func hostCertMetricsConfig(t *testing.T) TailscaleInstanceConfig {
	t.Helper()

	c := hostCertConfig(t)
	c.HostCertMetrics = &HostCertMetricsConfig{
		URL:          "https://metrics.example.internal/api/v1/import/prometheus",
		TokenSSMPath: "/tailscale/acme/hostcert-metrics-token",
	}

	return c
}

func TestValidateHostCertMetrics(t *testing.T) {
	t.Run("nil is off", func(t *testing.T) {
		assert.NoError(t, hostCertConfig(t).validateHostCertMetrics())
		assert.NoError(t, exampleConfig().validateHostCertMetrics())
	})

	t.Run("valid", func(t *testing.T) {
		assert.NoError(t, hostCertMetricsConfig(t).validateHostCertMetrics())
	})

	t.Run("refused without an enabled HostCert", func(t *testing.T) {
		c := hostCertMetricsConfig(t)
		c.HostCert = nil
		assert.ErrorContains(t, c.validateHostCertMetrics(), "HostCert is not enabled")

		c = hostCertMetricsConfig(t)
		c.HostCert.Enabled = false
		assert.ErrorContains(t, c.validateHostCertMetrics(), "HostCert is not enabled")
	})

	for name, url := range map[string]string{
		"empty":          "",
		"http":           "http://metrics.example.internal/x",
		"trailing slash": "https://metrics.example.internal/x/",
		"a query":        "https://metrics.example.internal/x?a=b",
		"a space":        "https://metrics.example.internal/a b",
		"a quote":        `https://metrics.example.internal/a"b`,
		"a dollar":       "https://metrics.example.internal/$x",
	} {
		t.Run("URL "+name, func(t *testing.T) {
			c := hostCertMetricsConfig(t)
			c.HostCertMetrics.URL = url
			assert.ErrorContains(t, c.validateHostCertMetrics(), "HostCertMetrics.URL")
		})
	}

	for name, path := range map[string]string{
		"empty":    "",
		"relative": "tailscale/acme/token",
		"trailing": "/tailscale/acme/",
		"a glob":   "/tailscale/*/token",
		"a space":  "/tailscale/a b",
	} {
		t.Run("TokenSSMPath "+name, func(t *testing.T) {
			c := hostCertMetricsConfig(t)
			c.HostCertMetrics.TokenSSMPath = path
			assert.ErrorContains(t, c.validateHostCertMetrics(), "HostCertMetrics.TokenSSMPath")
		})
	}

	t.Run("labels must be plain tokens", func(t *testing.T) {
		c := hostCertMetricsConfig(t)
		c.Tailnet = `a"b`
		assert.ErrorContains(t, c.validateHostCertMetrics(), "Tailnet")
	})
}

func TestUserDataHostCertMetricsOffByDefault(t *testing.T) {
	files, _ := writeFiles(t, buildTailscaleUserData(hostCertConfig(t)))
	assert.NotContains(t, files["/etc/tailscale-router/router.env"], "HOST_CERT_METRICS")

	// Set, but with no HostCert: nothing renders either (Validate refuses it).
	c := exampleConfig()
	c.HostCertMetrics = hostCertMetricsConfig(t).HostCertMetrics
	files, _ = writeFiles(t, buildTailscaleUserData(c))
	assert.NotContains(t, files["/etc/tailscale-router/router.env"], "HOST_CERT_METRICS")
}

func TestUserDataHostCertMetricsStagesConfig(t *testing.T) {
	c := hostCertMetricsConfig(t)
	require.NoError(t, c.validateHostCertMetrics())

	files, _ := writeFiles(t, buildTailscaleUserData(c))
	env := files["/etc/tailscale-router/router.env"]

	for _, want := range []string{
		`HOST_CERT_METRICS_URL="https://metrics.example.internal/api/v1/import/prometheus"`,
		`HOST_CERT_METRICS_TOKEN_SSM_PATH="/tailscale/acme/hostcert-metrics-token"`,
		`HOST_CERT_METRICS_ENV="example"`,
		`HOST_CERT_METRICS_TAILNET="acme"`,
	} {
		assert.Contains(t, env, want)
	}

	// The token itself is never in the user data: only where to read it.
	assert.NotContains(t, buildTailscaleUserData(c), "Bearer")
}

func TestUserDataHostCertMetricsGolden(t *testing.T) {
	c := hostCertMetricsConfig(t)
	require.NoError(t, c.validateHostCertMetrics())
	assertGolden(t, "userdata-hostcert-metrics.yaml", buildTailscaleUserData(c))
}

func TestUserDataHostCertMetricsFitsEC2Limit(t *testing.T) {
	c := sshCAConfig(t)
	c.OPKSSH = opksshConfig(t).OPKSSH
	c.HostCert = hostCertConfig(t).HostCert
	c.HostCertMetrics = hostCertMetricsConfig(t).HostCertMetrics
	require.NoError(t, c.validateHostCertMetrics())

	assert.Less(t, len(buildTailscaleUserData(c)), 12*1024)
}

// The role reads exactly the one parameter, and only when the push is on.
func TestRolePoliciesHostCertMetrics(t *testing.T) {
	names := func(c TailscaleInstanceConfig) []string {
		ps, err := rolePolicies(c, rsAccount)
		require.NoError(t, err)

		var out []string
		for _, p := range ps {
			out = append(out, p.Name)
		}

		return out
	}

	assert.Equal(t, []string{"ssm-auth-key", "kms-decrypt-ssm", "asg-lifecycle-hook"}, names(hostCertConfig(t)),
		"without the push the role is what it always was")

	c := hostCertMetricsConfig(t)
	c.Region = "eu-west-1"
	assert.Equal(t, []string{"ssm-auth-key", "kms-decrypt-ssm", "asg-lifecycle-hook", "ssm-hostcert-metrics-token"}, names(c))

	ps, err := rolePolicies(c, rsAccount)
	require.NoError(t, err)

	doc, err := ps[3].Policy(asg.PolicyContext{})
	require.NoError(t, err)

	var parsed struct {
		Statement []struct {
			Effect   string
			Action   []string
			Resource string
		}
	}
	require.NoError(t, json.Unmarshal([]byte(doc), &parsed))
	require.Len(t, parsed.Statement, 1)
	assert.Equal(t, "Allow", parsed.Statement[0].Effect)
	assert.Equal(t, []string{"ssm:GetParameter"}, parsed.Statement[0].Action)
	assert.Equal(t, "arn:aws:ssm:eu-west-1:"+rsAccount+":parameter/tailscale/acme/hostcert-metrics-token", parsed.Statement[0].Resource)
}

// ── router-setup.sh and the script it writes ────────────────────────────

func hostCertMetricsEnv() string {
	return hostCertEnv() + `HOST_CERT_METRICS_URL="https://metrics.example.internal/api/v1/import/prometheus"
HOST_CERT_METRICS_TOKEN_SSM_PATH="/tailscale/acme/hostcert-metrics-token"
HOST_CERT_METRICS_ENV="example"
HOST_CERT_METRICS_TAILNET="acme"
`
}

func TestRouterSetupHostCertMetricsOffInstallsNothing(t *testing.T) {
	root, _ := routerSetupHarness(t, hostCertEnv(), nil, noopSystemFuncs)

	mustNotExist(t, filepath.Join(root, "usr/local/sbin/openbao-hostcert-push.sh"))
	mustNotExist(t, filepath.Join(root, "etc/openbao-hostcert/metrics.env"))
	mustNotExist(t, filepath.Join(root, "var/lib/openbao-hostcert"))

	svc := mustRead(t, filepath.Join(root, "etc/systemd/system/openbao-hostcert.service"))
	assert.NotContains(t, svc, "ExecStopPost")
	assert.NotContains(t, svc, "StateDirectory")
}

func TestRouterSetupHostCertMetricsInstall(t *testing.T) {
	staged := map[string]string{
		"hostcert-ca.pem": "-----BEGIN CERTIFICATE-----\nexample\n-----END CERTIFICATE-----\n",
	}
	root, _ := routerSetupHarness(t, hostCertMetricsEnv(), staged, noopSystemFuncs)

	env := mustRead(t, filepath.Join(root, "etc/openbao-hostcert/metrics.env"))
	for _, want := range []string{
		"METRICS_URL=https://metrics.example.internal/api/v1/import/prometheus\n",
		"METRICS_TOKEN_SSM_PATH=/tailscale/acme/hostcert-metrics-token\n",
		"METRICS_ENV=example\n",
		"METRICS_TAILNET=acme\n",
		"METRICS_REGION=eu-west-1\n",
		"METRICS_CA_CERT=/etc/openbao-hostcert/ca.pem\n",
	} {
		assert.Contains(t, env, want)
	}

	info, err := os.Stat(filepath.Join(root, "etc/openbao-hostcert/metrics.env"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())

	info, err = os.Stat(filepath.Join(root, "usr/local/sbin/openbao-hostcert-push.sh"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o755), info.Mode().Perm())

	info, err = os.Stat(filepath.Join(root, "var/lib/openbao-hostcert"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), info.Mode().Perm())
	assert.Regexp(t, `^[0-9]+\n$`, mustRead(t, filepath.Join(root, "var/lib/openbao-hostcert/installed")))

	// After the sign, whatever its result, and never the sign's own status.
	svc := mustRead(t, filepath.Join(root, "etc/systemd/system/openbao-hostcert.service"))
	assert.Contains(t, svc, "ExecStart=/usr/local/sbin/openbao-hostcert-run.sh\n")
	assert.Contains(t, svc, "ExecStopPost=-/usr/local/sbin/openbao-hostcert-push.sh\n")
	assert.Contains(t, svc, "StateDirectory=openbao-hostcert\n")
	assert.Contains(t, svc, "ProtectSystem=strict", "the unit stays sandboxed")

	// The token is read at push time: it is nowhere on disk.
	assert.NotContains(t, env, "TOKEN=")

	// The wrapper is untouched: it still execs the signer, so the push can
	// never change what the signer exits with.
	assert.Contains(t, mustRead(t, filepath.Join(root, "usr/local/sbin/openbao-hostcert-run.sh")),
		`exec /usr/local/bin/openbao-hostcert --principal "$PRINCIPAL"`)
}

func TestRouterSetupHostCertMetricsNoCABundle(t *testing.T) {
	root, _ := routerSetupHarness(t, hostCertMetricsEnv(), nil, noopSystemFuncs)
	assert.NotContains(t, mustRead(t, filepath.Join(root, "etc/openbao-hostcert/metrics.env")), "METRICS_CA_CERT")
}

// pushHarness is the push script with its absolute paths pointed into a
// throwaway root and its external commands (curl, aws, tailscale, ssh-keygen)
// replaced by stubs on PATH, which record what they were asked to do.
type pushHarness struct {
	t      *testing.T
	root   string
	dir    string // the stubs and their recordings
	script string
	env    []string
}

const stubCurl = `#!/bin/bash
# IMDS: a token, then the instance id.
case "$*" in
  *api/token*) echo "imds-token"; exit 0 ;;
  *meta-data/instance-id*) echo "i-0abc123def456"; exit 0 ;;
esac
echo "$@" >> "$STUB_DIR/curl.args"
data=""; header=""
while [ $# -gt 0 ]; do
  case "$1" in
    -H) case "$2" in @*) header=$(cat "${2#@}") ;; esac; shift ;;
    --data-binary) data="$2"; shift ;;
  esac
  shift
done
printf '%s' "$data" > "$STUB_DIR/curl.body"
printf '%s\n' "$header" > "$STUB_DIR/curl.header"
[ -n "${STUB_CURL_FAIL:-}" ] && exit 28
printf '%s' "${STUB_HTTP_CODE:-204}"
`

const stubAWS = `#!/bin/bash
echo "$@" >> "$STUB_DIR/aws.args"
[ -n "${STUB_AWS_FAIL:-}" ] && exit 254
printf '%s\n' "${STUB_TOKEN-s3cr3t-token}"
`

const stubTailscale = `#!/bin/bash
echo '{"Self":{"DNSName": "ip-10-0-1-2.tailnet.example.ts.net."}}'
`

const stubSSHKeygen = `#!/bin/bash
[ -n "${STUB_NO_CERT:-}" ] && exit 1
cat <<'OUT'
/etc/ssh/ssh_host_ed25519_key-cert.pub:
        Type: ssh-ed25519-cert-v01@openssh.com host certificate
        Valid: from 2026-12-01T10:00:00 to 2026-12-02T10:00:00
        Principals:
                ip-10-0-1-2.tailnet.example.ts.net
OUT
`

func newPushHarness(t *testing.T) *pushHarness {
	t.Helper()

	root, _ := routerSetupHarness(t, hostCertMetricsEnv(), map[string]string{
		"hostcert-ca.pem": "-----BEGIN CERTIFICATE-----\nexample\n-----END CERTIFICATE-----\n",
	}, noopSystemFuncs)

	dir := t.TempDir()
	for name, body := range map[string]string{"curl": stubCurl, "aws": stubAWS, "tailscale": stubTailscale, "ssh-keygen": stubSSHKeygen} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755))
	}

	script := mustRead(t, filepath.Join(root, "usr/local/sbin/openbao-hostcert-push.sh"))

	require.NoError(t, os.MkdirAll(filepath.Join(root, "etc/ssh"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, "etc/ssh/ssh_host_ed25519_key-cert.pub"), []byte("cert\n"), 0o644))

	for old, repl := range map[string]string{
		"ENV_FILE=/etc/openbao-hostcert/metrics.env":  "ENV_FILE=" + shellQuote(filepath.Join(root, "etc/openbao-hostcert/metrics.env")),
		"STATE_DIR=/var/lib/openbao-hostcert":         "STATE_DIR=" + shellQuote(filepath.Join(root, "var/lib/openbao-hostcert")),
		"CERT=/etc/ssh/ssh_host_ed25519_key-cert.pub": "CERT=" + shellQuote(filepath.Join(root, "etc/ssh/ssh_host_ed25519_key-cert.pub")),
	} {
		require.Contains(t, script, old, "the push script lost the line a test points elsewhere")
		script = strings.ReplaceAll(script, old, repl)
	}

	path := filepath.Join(dir, "push.sh")
	require.NoError(t, os.WriteFile(path, []byte(script), 0o755))

	return &pushHarness{t: t, root: root, dir: dir, script: path}
}

// run executes the push script and requires exit 0, whatever happens.
func (h *pushHarness) run(args ...string) string {
	h.t.Helper()

	cmd := exec.Command("bash", append([]string{h.script}, args...)...)
	cmd.Env = append(os.Environ(), "PATH="+h.dir+":"+os.Getenv("PATH"), "STUB_DIR="+h.dir)
	cmd.Env = append(cmd.Env, h.env...)

	out, err := cmd.CombinedOutput()
	require.NoError(h.t, err, "the push must never fail its caller:\n%s", string(out))

	return string(out)
}

func (h *pushHarness) recorded(name string) string {
	b, err := os.ReadFile(filepath.Join(h.dir, name))
	if err != nil {
		return ""
	}

	return string(b)
}

func TestHostCertPushSuccess(t *testing.T) {
	h := newPushHarness(t)

	out := h.run("0")
	assert.Contains(t, out, "pushed: signed=1 http=204")

	body := h.recorded("curl.body")
	labels := `{env="example",tailnet="acme",instance="i-0abc123def456",hostname="ip-10-0-1-2.tailnet.example.ts.net"}`
	assert.Contains(t, body, "router_hostcert_sign_success"+labels+" 1\n")
	assert.Regexp(t, `router_hostcert_last_success_timestamp_seconds\{[^}]*\} [0-9]{10}\n`, body)
	assert.Contains(t, body, "router_hostcert_expiry_timestamp_seconds"+labels+" 1796205600\n", "2026-12-02T10:00:00Z")
	assert.Regexp(t, `router_hostcert_installed_timestamp_seconds\{[^}]*\} [0-9]{10}\n`, body)

	// The token goes in a header, read from SSM, and is on no command line.
	assert.Equal(t, "Authorization: Bearer s3cr3t-token\n", h.recorded("curl.header"))
	assert.NotContains(t, h.recorded("curl.args"), "s3cr3t-token")
	assert.Contains(t, h.recorded("curl.args"), "https://metrics.example.internal/api/v1/import/prometheus")
	assert.Contains(t, h.recorded("curl.args"), "--cacert /etc/openbao-hostcert/ca.pem")
	assert.Contains(t, h.recorded("aws.args"), "ssm get-parameter --name /tailscale/acme/hostcert-metrics-token --with-decryption")
	assert.Contains(t, h.recorded("aws.args"), "--region eu-west-1")

	assert.Regexp(t, `^[0-9]+\n$`, mustRead(t, filepath.Join(h.root, "var/lib/openbao-hostcert/last-success")))
}

// A failure reports 0 and re-sends the last success it remembers; with no
// success yet there is no last-success sample at all.
func TestHostCertPushFailureKeepsTheLastSuccess(t *testing.T) {
	h := newPushHarness(t)

	h.run("1")
	body := h.recorded("curl.body")
	assert.Contains(t, body, "router_hostcert_sign_success{")
	assert.Contains(t, body, "} 0\n")
	assert.NotContains(t, body, "last_success_timestamp", "never signed: nothing to report")
	assert.Contains(t, body, "router_hostcert_installed_timestamp_seconds", "the age a router that never signs is held to")

	h.run("0")
	first := strings.TrimSpace(mustRead(t, filepath.Join(h.root, "var/lib/openbao-hostcert/last-success")))

	h.run("1")
	body = h.recorded("curl.body")
	assert.Contains(t, body, "} 0\n")
	assert.Contains(t, body, "router_hostcert_last_success_timestamp_seconds")
	assert.Contains(t, body, fmt.Sprintf("} %s\n", first))
	assert.Equal(t, first, strings.TrimSpace(mustRead(t, filepath.Join(h.root, "var/lib/openbao-hostcert/last-success"))),
		"a failure must not move the last success")
}

// ExecStopPost passes no argument: systemd's SERVICE_RESULT is the result.
func TestHostCertPushReadsServiceResult(t *testing.T) {
	h := newPushHarness(t)
	h.env = []string{"SERVICE_RESULT=success"}
	h.run()
	assert.Contains(t, h.recorded("curl.body"), "router_hostcert_sign_success{")
	assert.Contains(t, h.recorded("curl.body"), "} 1\n")

	h.env = []string{"SERVICE_RESULT=exit-code"}
	h.run()
	assert.Contains(t, h.recorded("curl.body"), "} 0\n")
}

func TestHostCertPushWithoutACertificate(t *testing.T) {
	h := newPushHarness(t)
	h.env = []string{"STUB_NO_CERT=1"}
	require.NoError(t, os.Remove(filepath.Join(h.root, "etc/ssh/ssh_host_ed25519_key-cert.pub")))

	h.run("1")
	assert.NotContains(t, h.recorded("curl.body"), "expiry_timestamp")
	assert.Contains(t, h.recorded("curl.body"), "sign_success")
}

// Every way the push can go wrong exits 0 and says why. A token that cannot
// be read posts nothing.
func TestHostCertPushIsBestEffort(t *testing.T) {
	for name, tc := range map[string]struct {
		env      []string
		wantLog  string
		wantPost bool
	}{
		"SSM unreachable": {[]string{"STUB_AWS_FAIL=1"}, "not pushed: the bearer token could not be read", false},
		"no such token":   {[]string{"STUB_TOKEN=None"}, "not pushed: the bearer token could not be read", false},
		"empty token":     {[]string{"STUB_TOKEN="}, "not pushed: the bearer token could not be read", false},
		"endpoint down":   {[]string{"STUB_CURL_FAIL=1"}, "push failed: http=", true},
		"endpoint 401":    {[]string{"STUB_HTTP_CODE=401"}, "push failed: http=401", true},
		"endpoint 500":    {[]string{"STUB_HTTP_CODE=500"}, "push failed: http=500", true},
	} {
		t.Run(name, func(t *testing.T) {
			h := newPushHarness(t)
			h.env = tc.env

			out := h.run("0")
			assert.Contains(t, out, tc.wantLog)
			assert.Equal(t, tc.wantPost, h.recorded("curl.body") != "", "was a POST attempted")
			assert.NotContains(t, out, "s3cr3t-token", "the token is never logged")

			// The result is remembered whatever the push did.
			assert.FileExists(t, filepath.Join(h.root, "var/lib/openbao-hostcert/last-success"))
		})
	}

	t.Run("not configured", func(t *testing.T) {
		h := newPushHarness(t)
		require.NoError(t, os.Remove(filepath.Join(h.root, "etc/openbao-hostcert/metrics.env")))
		assert.Contains(t, h.run("0"), "skipped: the sign-result push is not configured")
		assert.Empty(t, h.recorded("curl.body"))
	})
}

// A hung endpoint or SSM call is cut off by the script's own bounds.
func TestHostCertPushIsBounded(t *testing.T) {
	if _, err := exec.LookPath("timeout"); err != nil {
		t.Skip("timeout not installed")
	}

	script := mustRead(t, routerSetupPath(t))
	for _, want := range []string{"timeout 15 aws ssm get-parameter", "timeout 20 curl -s -m 15 --connect-timeout 5"} {
		assert.Contains(t, script, want)
	}
}

func routerSetupPath(t *testing.T) string {
	t.Helper()

	p := filepath.Join(t.TempDir(), "router-setup.sh")
	require.NoError(t, os.WriteFile(p, []byte(routerSetupScript), 0o644))

	return p
}

// The boot signer pushes once, after its last attempt, behind a timeout and
// "|| true": a failing or absent push changes nothing about its exit.
func TestHostCertBootPushesAfterTheAttempts(t *testing.T) {
	root, _ := routerSetupHarness(t, hostCertMetricsEnv(), nil, noopSystemFuncs)
	boot := mustRead(t, filepath.Join(root, "usr/local/sbin/openbao-hostcert-boot.sh"))

	assert.Contains(t, boot, "PUSH=/usr/local/sbin/openbao-hostcert-push.sh")
	assert.Contains(t, boot, `timeout 40 "$PUSH" "$1" || true`)
	assert.Contains(t, boot, "push 0\n    exit 0")
	assert.Contains(t, boot, "push 1\nexit 0")
}

func hostCertBootWithPush(t *testing.T, runBody, pushBody string) (script, tmp string) {
	t.Helper()

	script, tmp, _ = hostCertBoot(t, runBody)
	push := filepath.Join(tmp, "push.sh")
	require.NoError(t, os.WriteFile(push, []byte("#!/bin/bash\n"+pushBody+"\n"), 0o755))

	b := mustRead(t, script)
	require.Contains(t, b, "PUSH=/usr/local/sbin/openbao-hostcert-push.sh")
	b = strings.ReplaceAll(b, "PUSH=/usr/local/sbin/openbao-hostcert-push.sh", "PUSH="+shellQuote(push))
	require.NoError(t, os.WriteFile(script, []byte(b), 0o755))

	return script, tmp
}

func TestHostCertBootPushesTheResult(t *testing.T) {
	record := `echo "$@" >> "$(dirname "$0")/pushed"`

	script, tmp := hostCertBootWithPush(t, `exit 0`, record)
	out, err := exec.Command("bash", script).CombinedOutput()
	require.NoError(t, err, string(out))
	assert.Equal(t, "0\n", mustRead(t, filepath.Join(tmp, "pushed")))

	script, tmp = hostCertBootWithPush(t, `exit 1`, record)
	out, err = exec.Command("bash", script).CombinedOutput()
	require.NoError(t, err, string(out))
	assert.Equal(t, "1\n", mustRead(t, filepath.Join(tmp, "pushed")), "one push after the last attempt, not one per attempt")
}

func TestHostCertBootSurvivesAFailingPush(t *testing.T) {
	script, _ := hostCertBootWithPush(t, `exit 0`, `exit 7`)
	out, err := exec.Command("bash", script).CombinedOutput()
	require.NoError(t, err, "a failing push must never fail the boot signer:\n%s", string(out))
	assert.Contains(t, string(out), "host certificate signed at boot")
}
