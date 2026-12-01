package awsrouter

import "errors"

// validateDisableSSH refuses SSH switched off together with any way to log
// in over it: a certificate login, opkssh or a host certificate on a router
// with no sshd is a configuration nobody meant. false (the default) is
// always valid.
func (c TailscaleInstanceConfig) validateDisableSSH() error {
	if !c.DisableSSH {
		return nil
	}

	if len(c.TrustedUserCAKeys) > 0 || len(c.AuthorizedPrincipals) > 0 {
		return errors.New("awsrouter: DisableSSH is set with TrustedUserCAKeys or AuthorizedPrincipals — a certificate login needs sshd")
	}

	if c.OPKSSH != nil && c.OPKSSH.Enabled {
		return errors.New("awsrouter: DisableSSH is set with OPKSSH — opkssh signs people in to sshd")
	}

	if c.HostCert != nil && c.HostCert.Enabled {
		return errors.New("awsrouter: DisableSSH is set with HostCert — a host certificate belongs to sshd")
	}

	return nil
}
