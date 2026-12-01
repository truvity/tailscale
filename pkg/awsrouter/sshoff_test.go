package awsrouter

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// DisableSSH renders one extra flag and nothing else: the default render is
// pinned byte-for-byte by TestUserDataDefaultUnchanged, so a fleet that does
// not set it keeps its launch template.
func TestUserDataDisableSSHRendersOnlyTheFlag(t *testing.T) {
	c := exampleConfig()
	c.DisableSSH = true
	require.NoError(t, c.validateDisableSSH())

	off := buildTailscaleUserData(c)
	base := buildTailscaleUserData(exampleConfig())

	assert.Equal(t, base, strings.Replace(off, "      SSH_OFF=\"true\"\n", "", 1))

	files, _ := writeFiles(t, off)
	assert.Contains(t, files["/etc/tailscale-router/router.env"], `SSH_OFF="true"`)
	assert.NotContains(t, files["/etc/tailscale-router/router.env"], `SSH_USER_CA="true"`)
}

func TestUserDataDefaultHasNoSSHOffFlag(t *testing.T) {
	files, _ := writeFiles(t, buildTailscaleUserData(exampleConfig()))

	assert.NotContains(t, files["/etc/tailscale-router/router.env"], "SSH_OFF")
}

func TestValidateDisableSSH(t *testing.T) {
	cases := map[string]struct {
		mutate  func(*testing.T, *TailscaleInstanceConfig)
		wantErr string
	}{
		"on its own": {mutate: func(_ *testing.T, c *TailscaleInstanceConfig) { c.DisableSSH = true }},
		"off with every login path set": {mutate: func(t *testing.T, c *TailscaleInstanceConfig) {
			*c = sshCAConfig(t)
			c.OPKSSH = opksshConfig(t).OPKSSH
			c.HostCert = hostCertConfig(t).HostCert
		}},
		"with a certificate login": {mutate: func(t *testing.T, c *TailscaleInstanceConfig) {
			*c = sshCAConfig(t)
			c.DisableSSH = true
		}, wantErr: "TrustedUserCAKeys"},
		"with opkssh": {mutate: func(t *testing.T, c *TailscaleInstanceConfig) {
			*c = opksshConfig(t)
			c.DisableSSH = true
		}, wantErr: "OPKSSH"},
		"with a host certificate": {mutate: func(t *testing.T, c *TailscaleInstanceConfig) {
			*c = hostCertConfig(t)
			c.DisableSSH = true
		}, wantErr: "HostCert"},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			c := exampleConfig()
			tc.mutate(t, &c)

			err := c.validateDisableSSH()
			if tc.wantErr == "" {
				require.NoError(t, err)

				return
			}

			require.ErrorContains(t, err, tc.wantErr)
		})
	}
}

func TestFleetArgsCarryDisableSSH(t *testing.T) {
	assert.False(t, FleetArgs{}.InstanceConfig(pulumi.IDOutput{}, nil).DisableSSH, "off by default")
	assert.True(t, FleetArgs{DisableSSH: true}.InstanceConfig(pulumi.IDOutput{}, nil).DisableSSH)
}

// With SSH_OFF the script removes ec2-instance-connect, stops and masks
// sshd, and takes the ssh service out of the public zone; it writes no sshd
// drop-in of a login path and never reloads sshd.
func TestRouterSetupSSHOff(t *testing.T) {
	env := strings.Replace(baseEnv, `HOST_CERT="false"`, `HOST_CERT="false"`+"\n"+`SSH_OFF="true"`, 1)

	root, _ := routerSetupHarness(t, env, nil, noopSystemFuncs+`
svc_disable_now() { echo "svc_disable_now $*" >> "$ROOT/calls.log"; }
svc_mask() { echo "svc_mask $*" >> "$ROOT/calls.log"; }
`)

	calls := mustRead(t, filepath.Join(root, "calls.log"))
	assert.Contains(t, calls, "pkg_remove ec2-instance-connect ec2-instance-connect-selinux")
	assert.Contains(t, calls, "svc_disable_now sshd.service sshd.socket")
	assert.Contains(t, calls, "svc_mask sshd.service sshd.socket")
	assert.Contains(t, calls, "fw --permanent --zone=public --remove-service=ssh")
	assert.NotContains(t, calls, "svc_reload_or_restart sshd")
	assert.NotContains(t, calls, "sshd_check")

	mustNotExist(t, filepath.Join(root, "etc/ssh/sshd_config.d/10-ssh-login.conf"))
	mustNotExist(t, filepath.Join(root, "etc/ssh/sshd_config.d/10-user-ca.conf"))
	mustNotExist(t, filepath.Join(root, "etc/ssh/sshd_config.d/60-opk-ssh.conf"))
	mustNotExist(t, filepath.Join(root, "etc/ssh/sshd_config.d/70-hostcert.conf"))
}

func TestRouterSetupSSHOffIsOffByDefault(t *testing.T) {
	for name, env := range map[string]string{
		"unset": baseEnv,
		"false": strings.Replace(baseEnv, `HOST_CERT="false"`, `HOST_CERT="false"`+"\n"+`SSH_OFF="false"`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			root, _ := routerSetupHarness(t, env, nil, noopSystemFuncs+`
svc_disable_now() { echo "svc_disable_now $*" >> "$ROOT/calls.log"; }
svc_mask() { echo "svc_mask $*" >> "$ROOT/calls.log"; }
`)

			calls := mustRead(t, filepath.Join(root, "calls.log"))
			assert.NotContains(t, calls, "svc_disable_now")
			assert.NotContains(t, calls, "svc_mask")
			assert.NotContains(t, calls, "pkg_remove ec2-instance-connect")
			assert.NotContains(t, calls, "remove-service=ssh")
		})
	}
}
