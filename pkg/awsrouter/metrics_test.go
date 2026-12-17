package awsrouter

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/truvity/asg"
)

func metricsConfig() TailscaleInstanceConfig {
	c := exampleConfig()
	c.Metrics = &MetricsConfig{
		Enabled:          true,
		AlloyVersion:     "1.23.0",
		AlloySHA256:      strings.Repeat("b", 64),
		URL:              "https://metrics.example.internal/api/v1/write",
		TokenSSMPath:     "/example/metrics/token",
		TokenKMSKeyAlias: "example/data",
		CABundle:         testCABundlePEM,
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
		"version":       func(m *MetricsConfig) { m.AlloyVersion = "v1.23.0" },
		"sha256":        func(m *MetricsConfig) { m.AlloySHA256 = strings.Repeat("B", 64) },
		"http url":      func(m *MetricsConfig) { m.URL = "http://metrics.example.internal/api/v1/write" },
		"quoted url":    func(m *MetricsConfig) { m.URL = `https://metrics.example.internal/"x` },
		"relative path": func(m *MetricsConfig) { m.TokenSSMPath = "example/metrics/token" },
		"path with $":   func(m *MetricsConfig) { m.TokenSSMPath = "/example/$x" },
		"alias prefix":  func(m *MetricsConfig) { m.TokenKMSKeyAlias = "alias/example/data" },
		"ca bundle":     func(m *MetricsConfig) { m.CABundle = "not a certificate" },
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
	assert.NotContains(t, files, "/etc/tailscale-router/metrics-ca.pem")

	disabled := metricsConfig()
	disabled.Metrics.Enabled = false
	assert.Equal(t, buildTailscaleUserData(exampleConfig()), buildTailscaleUserData(disabled))
}

func TestUserDataMetricsStagesConfig(t *testing.T) {
	c := metricsConfig()
	require.NoError(t, c.validateMetrics())

	userData := buildTailscaleUserData(c)
	files, _ := writeFiles(t, userData)

	env := files["/etc/tailscale-router/router.env"]
	for _, want := range []string{
		`METRICS="true"`,
		`TAILNET="acme"`,
		`METRICS_ALLOY_VERSION="1.23.0"`,
		`METRICS_ALLOY_SHA256="` + strings.Repeat("b", 64) + `"`,
		`METRICS_URL="https://metrics.example.internal/api/v1/write"`,
		`METRICS_TOKEN_SSM_PATH="/example/metrics/token"`,
	} {
		assert.Contains(t, env, want)
	}

	assert.Equal(t, testCABundlePEM, files["/etc/tailscale-router/metrics-ca.pem"])
	assert.Contains(t, userData, "  - unzip\n")
}

func TestMetricsPolicy(t *testing.T) {
	none, err := metricsPolicy(exampleConfig(), "123456789012")
	require.NoError(t, err)
	assert.Nil(t, none)

	p, err := metricsPolicy(metricsConfig(), "123456789012")
	require.NoError(t, err)
	require.NotNil(t, p)
	assert.Equal(t, "metrics-token", p.Name)

	doc, err := p.Policy(asg.PolicyContext{})
	require.NoError(t, err)

	var got struct {
		Statement []struct {
			Action    []string
			Resource  string
			Condition map[string]map[string]string
		}
	}
	require.NoError(t, json.Unmarshal([]byte(doc), &got))
	require.Len(t, got.Statement, 2)

	assert.Equal(t, []string{"ssm:GetParameter"}, got.Statement[0].Action)
	assert.Equal(t, "arn:aws:ssm:eu-west-1:123456789012:parameter/example/metrics/token", got.Statement[0].Resource)

	assert.Equal(t, []string{"kms:Decrypt"}, got.Statement[1].Action)
	assert.Equal(t, "alias/example/data", got.Statement[1].Condition["ForAnyValue:StringEquals"]["kms:ResourceAliases"])
}

func TestMetricsPolicyDefaultKey(t *testing.T) {
	c := metricsConfig()
	c.Metrics.TokenKMSKeyAlias = ""

	p, err := metricsPolicy(c, "123456789012")
	require.NoError(t, err)

	doc, err := p.Policy(asg.PolicyContext{})
	require.NoError(t, err)
	assert.Contains(t, doc, `"alias/aws/ssm"`)
}

func TestAlloyURL(t *testing.T) {
	assert.Equal(t, "https://github.com/grafana/alloy/releases/download/v1.23.0/alloy-linux-arm64.zip", AlloyURL("1.23.0"))
}
