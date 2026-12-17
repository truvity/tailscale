package awsrouter

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/truvity/asg"
)

func metricsConfig() TailscaleInstanceConfig {
	c := exampleConfig()
	c.Metrics = &MetricsConfig{
		Enabled:             true,
		NodeExporterVersion: "1.13.1",
		NodeExporterSHA256:  strings.Repeat("b", 64),
		SourceCIDRs:         []string{"10.0.0.0/16", "10.1.0.0/16"},
	}

	return c
}

func TestValidateMetrics(t *testing.T) {
	require.NoError(t, exampleConfig().validateMetrics(), "nil Metrics is valid")

	off := metricsConfig()
	off.Metrics = &MetricsConfig{}
	require.NoError(t, off.validateMetrics(), "a disabled, empty Metrics is valid")

	require.NoError(t, metricsConfig().validateMetrics())

	for name, edit := range map[string]func(*MetricsConfig){
		"version":           func(m *MetricsConfig) { m.NodeExporterVersion = "v1.13.1" },
		"sha256":            func(m *MetricsConfig) { m.NodeExporterSHA256 = strings.Repeat("B", 64) },
		"privileged port":   func(m *MetricsConfig) { m.Port = 80 },
		"wireguard port":    func(m *MetricsConfig) { m.Port = wireGuardPort },
		"port too high":     func(m *MetricsConfig) { m.Port = 70000 },
		"no sources":        func(m *MetricsConfig) { m.SourceCIDRs = nil },
		"everyone":          func(m *MetricsConfig) { m.SourceCIDRs = []string{"0.0.0.0/0"} },
		"not a cidr":        func(m *MetricsConfig) { m.SourceCIDRs = []string{"10.0.0.1"} },
		"host bits set":     func(m *MetricsConfig) { m.SourceCIDRs = []string{"10.0.0.1/16"} },
		"ipv6":              func(m *MetricsConfig) { m.SourceCIDRs = []string{"fd00::/8"} },
		"shell in the list": func(m *MetricsConfig) { m.SourceCIDRs = []string{"10.0.0.0/16 $(x)"} },
	} {
		c := metricsConfig()
		edit(c.Metrics)
		assert.Error(t, c.validateMetrics(), name)
	}
}

// Without Metrics the user data is the same bytes as before the input
// existed; the default golden (userdata_test.go) pins that too.
func TestUserDataDefaultHasNoMetrics(t *testing.T) {
	files, _ := writeFiles(t, buildTailscaleUserData(exampleConfig()))

	assert.NotContains(t, files["/etc/tailscale-router/router.env"], "METRICS")

	disabled := metricsConfig()
	disabled.Metrics.Enabled = false
	assert.Equal(t, buildTailscaleUserData(exampleConfig()), buildTailscaleUserData(disabled))
}

func TestUserDataMetricsStagesConfig(t *testing.T) {
	c := metricsConfig()
	require.NoError(t, c.validateMetrics())

	files, _ := writeFiles(t, buildTailscaleUserData(c))

	env := files["/etc/tailscale-router/router.env"]
	for _, want := range []string{
		`METRICS="true"`,
		`METRICS_NODE_EXPORTER_VERSION="1.13.1"`,
		`METRICS_NODE_EXPORTER_SHA256="` + strings.Repeat("b", 64) + `"`,
		`METRICS_PORT="9100"`,
		`METRICS_SOURCE_CIDRS="10.0.0.0/16,10.1.0.0/16"`,
	} {
		assert.Contains(t, env, want)
	}
}

func TestMetricsIngressRule(t *testing.T) {
	assert.Len(t, ingressRules(exampleConfig()), 1, "the WireGuard rule alone without Metrics")

	c := metricsConfig()
	c.Metrics.Port = 9200

	rules := ingressRules(c)
	require.Len(t, rules, 2)
	assert.Equal(t, asg.Rule{
		Description: "Router metrics (node_exporter) for the scraper",
		Protocol:    "tcp",
		FromPort:    9200,
		ToPort:      9200,
		CIDRs:       []string{"10.0.0.0/16", "10.1.0.0/16"},
	}, rules[1])
	assert.False(t, rules[1].World)

	name := ingressRuleName(c, func(s string) string { return "p-" + s })
	assert.Equal(t, "p-tailscale-sg-ingress-wireguard", name(0, 0))
	assert.Equal(t, "p-tailscale-sg-ingress-metrics", name(1, 0))

	c.AcceptRoutes = []string{"172.16.0.0/16"}
	c.LocalCIDRs = []string{"10.0.0.0/16"}
	require.Len(t, ingressRules(c), 3)

	name = ingressRuleName(c, func(s string) string { return "p-" + s })
	assert.Equal(t, "p-tailscale-sg-ingress-accepted-routes", name(1, 0))
	assert.Equal(t, "p-tailscale-sg-ingress-metrics", name(2, 0))
}

func TestMetricsInstanceTags(t *testing.T) {
	assert.Equal(t, map[string]string{TagEnvironment: "example"}, instanceTags(exampleConfig()))

	c := metricsConfig()
	assert.Equal(t, map[string]string{
		TagEnvironment: "example",
		TagTailnet:     "acme",
		TagMetricsPort: "9100",
	}, instanceTags(c))
}

func TestNodeExporterURL(t *testing.T) {
	assert.Equal(t,
		"https://github.com/prometheus/node_exporter/releases/download/v1.13.1/node_exporter-1.13.1.linux-arm64.tar.gz",
		NodeExporterURL("1.13.1"))
}
