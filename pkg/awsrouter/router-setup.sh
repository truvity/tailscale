#!/bin/bash
# router-setup.sh — the Tailscale subnet router's setup logic: a swap
# file when the disk has room, chrony, audit rules, persistent and
# size-capped journald, sshd hardening, the tailnet repo and
# join unit, optional SSH user-certificate login (ssh.go), optional
# opkssh OIDC sign-in (opkssh.go) — either of which gets the SSH login
# lockdown — and optional SSH host certificates via truvity/openbao's
# cmd/openbao-hostcert (hostcert.go): signed once as soon as the router
# is on the tailnet, then renewed by a timer.
#
# GENERIC and VERSION-PINNED. Every router — any environment, any
# tailnet, with or without the optional features — downloads this SAME
# file for a given truvity/tailscale release: it is published verbatim
# as that release's GitHub Release asset `router-setup-vX.Y.Z.sh`
# (.goreleaser.yaml) and embedded byte-for-byte into the Go module
# (pkg/awsrouter/bootstrap.go's `go:embed`), so the sha256 a consumer's
# own build computes from the embedded copy is exactly the sha256 of
# the asset a router downloads — both are the same git blob at the tag.
# The small cloud-init bootstrap (tailscale_userdata.yaml.gotmpl) pins
# that digest and refuses to run a download that doesn't match
# (docs/safety.md, "The bootstrap split").
#
# Per-router values (region, routes, the SSM auth-key path, ASG/hook
# names) and feature flags (SSH_USER_CA, OPKSSH, HOST_CERT) come from
# $ROUTER_SETUP_ROOT/etc/tailscale-router/router.env, written by
# cloud-init — never from arguments or from Go templating in this file.
# A few small, literal, per-router files sit alongside it (the CA public
# keys, each user's authorized_principals, opkssh's providers/auth_id
# lines) — see the write_files list this script's caller renders.
#
# ROUTER_SETUP_ROOT prefixes every absolute path this script writes or
# reads. Empty (production default) means "/". pkg/awsrouter's tests set
# it to a throwaway directory so the exact same code path that runs on a
# real router can run, for real, in a test — see router_setup_test.go.
# The handful of operations that need a real AL2023 host (package
# installs, service management, SELinux module compilation, network
# fetches) are isolated in the functions below so a test can override
# them; nothing else is different between a test run and a real one.
#
# This file is sourced, never executed directly, when
# ROUTER_SETUP_SOURCE_ONLY=1 (set by tests) — main() then runs only when
# a caller invokes it explicitly. Mirrors opkssh's own install-linux.sh
# SHUNIT_RUNNING convention.
set -uo pipefail

ROOT="${ROUTER_SETUP_ROOT:-}"
CONF_DIR="$ROOT/etc/tailscale-router"

log() { echo "$(date -u '+%Y-%m-%dT%H:%M:%SZ') router-setup: $*"; }

# own is a best-effort chown: it always succeeds (as root, on a real
# router, it is not — this is defense in depth, not a fallback anyone
# should rely on) so a test running unprivileged can still exercise
# every other line of this script against a throwaway ROOT.
own() { chown "$1" "$2" 2>/dev/null || true; }

# ── The handful of operations a test cannot run for real ─────────────
# Defined as functions (not called directly), so a test can override
# any of them by defining a same-named function AFTER sourcing this
# file and BEFORE calling main — bash always uses the most recently
# defined function body.
pkg_remove() { dnf remove -y "$@" || true; }
svc_enable_now() { systemctl enable --now "$@"; }
svc_restart() { systemctl restart "$@"; }
svc_reload_or_restart() { systemctl reload "$1" 2>/dev/null || systemctl restart "$1"; }
fw() { firewall-cmd "$@"; }
time_step() {
  for i in 1 2 3; do
    chronyc makestep && return 0
    log "chronyc makestep attempt $i failed, retrying..."
    sleep 2
  done
  return 0
}
sysctl_apply() { sysctl --system; }
selinux_status() { command -v getenforce >/dev/null 2>&1 && getenforce || echo Disabled; }
selinux_load_module() {
  # $1 = path to the .te file already downloaded and checksum-verified.
  local te="$1" d
  d="$(dirname "$te")"
  restorecon /usr/local/bin/opkssh || true
  checkmodule -M -m -o "$d/opkssh.mod" "$te" &&
    semodule_package -o "$d/opkssh.pp" -m "$d/opkssh.mod" &&
    semodule -i "$d/opkssh.pp"
}
ensure_user_group() {
  local user="$1" group="$2"
  getent group "$group" >/dev/null || groupadd --system "$group"
  id -u "$user" >/dev/null 2>&1 || useradd -r -M -s /sbin/nologin -g "$group" "$user"
}
sshd_check() { sshd -t; }
# fetch_verify downloads $1 (a URL) to $2 (a destination path) and
# checks it against $3 (a lowercase sha256 hex digest). Fail closed: any
# failure — download or checksum — is a non-zero return, never a
# half-written or unverified file left where the caller would use it.
fetch_verify() {
  local url="$1" dest="$2" want="$3"
  curl -fsSL -o "$dest" "$url" || return 1
  printf '%s  %s\n' "$want" "$dest" | sha256sum -c - >/dev/null 2>&1
}
# extract_binary pulls $3 (a member name) out of $1 (a .tar.gz already
# fetch_verify'd) into $2 (a directory). Its own function, like
# fetch_verify, so a test can stub it: the fixture bytes fetch_verify's
# own test stub writes are not a real archive.
extract_binary() {
  tar -xzf "$1" -C "$2" "$3"
}
# The swap file's host operations: free space, allocation and
# activation. Functions for the same reason as the ones above: a test
# cannot swapon, and picks the free space it wants to exercise.
free_mib() { df --output=avail -BM "$1" | tail -n 1 | tr -dc '0-9'; }
swap_active() { swapon --show=NAME --noheadings 2>/dev/null | grep -qx "$1"; }
swap_alloc() {
  fallocate -l "${2}M" "$1" 2>/dev/null || dd if=/dev/zero of="$1" bs=1M count="$2" status=none
}
swap_on() { mkswap "$1" >/dev/null && swapon "$1"; }

# ── Swap ───────────────────────────────────────────────────────────────
#
# dnf headroom (the join's tailscale install, dnf-automatic, the nightly
# upgrade) on a 1 GB instance. Created here, not by cloud-init's `swap:`
# module, because that one writes its file unconditionally: on a 2 GiB
# root volume it failed with ENOSPC and left no swap at all. This one
# checks first, and a disk without room is a logged skip, never a failed
# setup: a router without swap still routes.

SWAP_FILE=/swapfile
SWAP_MIB=1024
# Free space the root filesystem keeps AFTER the swap file exists: the
# journal (capped below), dnf's cache and the nightly upgrade live there.
SWAP_RESERVE_MIB=1024

setup_swap() {
  local f="$ROOT$SWAP_FILE" free need
  if swap_active "$SWAP_FILE"; then
    log "swap: $SWAP_FILE already active"
    return 0
  fi
  need=$((SWAP_MIB + SWAP_RESERVE_MIB))
  free="$(free_mib "$ROOT/")"
  if [ -z "$free" ] || [ "$free" -lt "$need" ]; then
    log "swap: skipped, ${free:-unknown} MiB free on /, need ${need} MiB (${SWAP_MIB} MiB swap + ${SWAP_RESERVE_MIB} MiB kept free)"
    return 0
  fi
  rm -f "$f"
  if ! { swap_alloc "$f" "$SWAP_MIB" && chmod 0600 "$f" && swap_on "$f"; }; then
    log "swap: creating $SWAP_FILE failed, continuing without swap"
    rm -f "$f"
    return 0
  fi
  if ! grep -qs "^$SWAP_FILE[[:space:]]" "$ROOT/etc/fstab"; then
    echo "$SWAP_FILE none swap sw 0 0" >>"$ROOT/etc/fstab"
  fi
  log "swap: ${SWAP_MIB} MiB at $SWAP_FILE active (${free} MiB was free)"
}

# ── Static configuration (identical on every router) ──────────────────

write_static_files() {
  mkdir -p "$ROOT/etc/chrony.d"
  cat >"$ROOT/etc/chrony.d/99-hardening.conf" <<'EOF'
# Amazon Time Sync Service (link-local, no network dependency)
server 169.254.169.123 prefer iburst minpoll 4 maxpoll 6
# Amazon NTP pool as fallback
pool time.aws iburst
EOF

  mkdir -p "$ROOT/etc/sysctl.d"
  cat >"$ROOT/etc/sysctl.d/99-tailscale.conf" <<'EOF'
net.ipv4.ip_forward=1
net.ipv6.conf.all.forwarding=1
EOF

  mkdir -p "$ROOT/etc/audit/rules.d"
  cat >"$ROOT/etc/audit/rules.d/99-iso27001.rules" <<'EOF'
-w /etc/passwd -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/sudoers -p wa -k privilege
-w /var/log/secure -p wa -k logins
EOF

  mkdir -p "$ROOT/etc/systemd/journald.conf.d"
  cat >"$ROOT/etc/systemd/journald.conf.d/99-persistent.conf" <<'EOF'
[Journal]
Storage=persistent
EOF
  # journald's own default is 10% of the filesystem (up to 4 GiB); a
  # fixed cap keeps the persistent journal from growing with the disk.
  cat >"$ROOT/etc/systemd/journald.conf.d/99-size-cap.conf" <<'EOF'
[Journal]
SystemMaxUse=200M
EOF

  mkdir -p "$ROOT/etc/ssh/sshd_config.d"
  cat >"$ROOT/etc/ssh/sshd_config.d/99-hardening.conf" <<'EOF'
PermitRootLogin no
PasswordAuthentication no
MaxAuthTries 3
ClientAliveInterval 300
ClientAliveCountMax 2
EOF

  mkdir -p "$ROOT/etc/yum.repos.d"
  cat >"$ROOT/etc/yum.repos.d/tailscale.repo" <<'EOF'
[tailscale-stable]
name=Tailscale stable
baseurl=https://pkgs.tailscale.com/stable/amazon-linux/2023/$basearch
enabled=1
type=rpm
repo_gpgcheck=1
gpgcheck=1
gpgkey=https://pkgs.tailscale.com/stable/amazon-linux/2023/repo.gpg
EOF

  mkdir -p "$ROOT/usr/local/sbin"
  cat >"$ROOT/usr/local/sbin/nightly-update-reboot.sh" <<'EOF'
#!/bin/bash
set -euo pipefail
exec >> /var/log/nightly-update-reboot.log 2>&1
echo "$(date -u '+%Y-%m-%dT%H:%M:%SZ') Starting nightly update cycle"

DELAY=$((RANDOM % 7200))
echo "Sleeping ${DELAY}s before update"
sleep "$DELAY"

dnf upgrade -y

set +e
needs-restarting -r > /dev/null 2>&1
rc=$?
set -e
if [ "$rc" -eq 0 ]; then
  echo "No reboot required"
elif [ "$rc" -eq 1 ]; then
  echo "Reboot required — rebooting now"
  reboot
else
  echo "needs-restarting failed with exit code $rc — aborting"
  exit 1
fi
EOF
  chmod 0755 "$ROOT/usr/local/sbin/nightly-update-reboot.sh"

  mkdir -p "$ROOT/etc/cron.d"
  cat >"$ROOT/etc/cron.d/nightly-update-reboot" <<'EOF'
0 0 * * * root /usr/local/sbin/nightly-update-reboot.sh
EOF

  mkdir -p "$ROOT/etc/systemd/system/cloud-final.service.d"
  cat >"$ROOT/etc/systemd/system/cloud-final.service.d/99-tailscale-join.conf" <<'EOF'
[Service]
# StopPost also fires when cloud-final FAILS (e.g. killed mid-modules): the
# join must not depend on cloud-init finishing cleanly. It fires at
# shutdown too; the script skips that pass.
ExecStartPost=-/usr/local/sbin/tailscale-join.sh
ExecStopPost=-/usr/local/sbin/tailscale-join.sh
EOF

  mkdir -p "$ROOT/etc/systemd/system"
  cat >"$ROOT/etc/systemd/system/tailscale-join.service" <<'EOF'
[Unit]
Description=Tailscale subnet-router join (idempotent, survives first-boot reboot)
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/tailscale-join.sh
StandardOutput=journal+console
TimeoutStartSec=900
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF
}

# ── Per-router configuration (values come from router.env) ───────────

write_join_script() {
  mkdir -p "$ROOT/usr/local/sbin"
  # $REGION/$ASG_NAME/$LIFECYCLE_HOOK_NAME/$SSM_AUTH_KEY_PATH/
  # $ADVERTISE_ROUTES are substituted NOW, from router.env; every other
  # $-prefixed name here is backslash-escaped so it reaches the written
  # file literally and is evaluated at JOIN time instead.
  cat >"$ROOT/usr/local/sbin/tailscale-join.sh" <<EOF
#!/bin/bash
# Runs on EVERY boot (cloud-final drop-in + bootcmd + runcmd all arm it).
# Because of warm pools, a lifecycle action fires BOTH at warm-pool entry
# and again when the stopped instance starts into service, and an instance
# that sat stopped for weeks has lost its ephemeral tailnet node. So every
# pass joins (tailscale up, then waits until the node is online with its
# routes advertised) and only then completes the action CONTINUE; a pass
# that cannot join completes it ABANDON. The marker only records that a
# pass has succeeded once; nothing branches on it.
set -uo pipefail
MARKER=/var/lib/tailscale-join.done
LOCK=/run/tailscale-join.lock
# Nothing to join at shutdown. The cloud-final drop-in runs this script
# again as ExecStopPost, which also fires when the instance is stopped
# into the warm pool or terminated; systemd then refuses every start job
# ("Transaction ... is destructive"), so the pass would retry for its whole
# budget (ten minutes) and hold the shutdown up. \`is-system-running\` is
# "stopping" exactly while shutdown.target is active or queued, whatever
# the cause (poweroff, reboot, halt, a stop from the API). A failed
# cloud-final on a running system, the case ExecStopPost is for, reports
# running, degraded or starting, and joins as before. Checked before the
# log redirect and the lock: it needs neither.
if [ "\$(systemctl is-system-running 2>/dev/null)" = stopping ]; then
  echo "\$(date -u '+%Y-%m-%dT%H:%M:%SZ') tailscale-join: system is shutting down; no join pass"
  exit 0
fi
# Log file AND stdout: both callers send stdout to the serial console,
# so \`aws ec2 get-console-output\` shows a join failing without a shell.
exec > >(tee -a /var/log/tailscale-join.log) 2>&1
# Single-flight: the cloud-final drop-in and the systemd unit both start
# this script at boot, at the same moment, and two concurrent passes
# raced each other (a dnf GPG-check failure, a second
# complete-lifecycle-action with no action left). The pass holding the
# lock does the whole job; a second one leaves it to that pass. The lock
# is opened after the tee above, so tee never inherits it, and /run is
# emptied every boot, so a lock never outlives its boot. No lock at all
# (no flock binary, /run not writable) runs the pass unlocked, as before
# this lock existed, rather than skipping the join on every boot.
if command -v flock >/dev/null 2>&1 && exec 9>"\$LOCK"; then
  if ! flock -n 9; then
    echo "\$(date -u '+%Y-%m-%dT%H:%M:%SZ') tailscale-join: another pass holds the lock; leaving the join to it"
    exit 0
  fi
else
  echo "\$(date -u '+%Y-%m-%dT%H:%M:%SZ') tailscale-join: no lock (flock or \$LOCK unavailable); running unlocked"
fi
echo "\$(date -u '+%Y-%m-%dT%H:%M:%SZ') tailscale-join boot pass (marker: \$([ -f \$MARKER ] && echo present || echo absent))"

# Knobs a test turns down; a router never sets them.
RETRY_SLEEP=\${JOIN_RETRY_SLEEP:-15}
READY_ATTEMPTS=\${JOIN_READY_ATTEMPTS:-12}
READY_SLEEP=\${JOIN_READY_SLEEP:-5}
BUDGET=\${JOIN_BUDGET_SECONDS:-600}

# The SSH host certificate, signed NOW (hostcert.go): after the router
# is on the tailnet (the certificate's principal is its tailnet name)
# and BEFORE the lifecycle action completes, so a router is InService
# already presenting a CA-signed host key, instead of only its plain one
# until openbao-hostcert.timer first fires 5-15 minutes after boot.
# Bounded and fail-safe: openbao-hostcert-boot.sh always exits 0 within
# a few minutes, and a router without HOST_CERT has no such script.
sign_host_cert() {
  [ -x /usr/local/sbin/openbao-hostcert-boot.sh ] || return 0
  /usr/local/sbin/openbao-hostcert-boot.sh || true
}

# complete_hook ends the pending launch lifecycle action with \$1
# (CONTINUE or ABANDON). No-op (swallowed error) when no lifecycle action
# is pending, as on every boot of an instance already in service.
complete_hook() {
  TOKEN=\$(curl -sX PUT "http://169.254.169.254/latest/api/token" -H "X-aws-ec2-metadata-token-ttl-seconds: 300")
  INSTANCE_ID=\$(curl -s -H "X-aws-ec2-metadata-token: \$TOKEN" http://169.254.169.254/latest/meta-data/instance-id)
  aws autoscaling complete-lifecycle-action \\
    --lifecycle-hook-name $LIFECYCLE_HOOK_NAME \\
    --auto-scaling-group-name $ASG_NAME \\
    --instance-id "\$INSTANCE_ID" \\
    --lifecycle-action-result "\$1" \\
    --region $REGION || true
}

# node_ready: tailscaled reports this node Running and online, and its
# preferences advertise every route in ADVERTISE_ROUTES. Prints nothing
# of the status or the preferences (the preferences hold the node key).
node_ready() {
  tailscale status --json 2>/dev/null | python3 -c '
import json, sys
st = json.load(sys.stdin)
sys.exit(0 if st.get("BackendState") == "Running" and (st.get("Self") or {}).get("Online") else 1)
' || return 1
  tailscale debug prefs 2>/dev/null | python3 -c '
import ipaddress, json, sys
want = {ipaddress.ip_network(r, strict=False) for r in sys.argv[1].split(",")}
have = {ipaddress.ip_network(r, strict=False) for r in (json.load(sys.stdin).get("AdvertiseRoutes") or [])}
sys.exit(0 if want <= have else 1)
' "$ADVERTISE_ROUTES"
}

# join_tailnet is one attempt at being a working router: tailscaled
# running, \`tailscale up\` with the key from the parameter store and the
# same flags every boot, then a bounded wait until the node is online with
# its routes advertised. It runs on EVERY boot, not only the first: a
# warm-pool instance that sat stopped for weeks has lost its ephemeral
# tailnet node, and tailscaled's persisted state alone does not bring it
# back. With the node still registered the call changes nothing.
join_tailnet() {
  if ! command -v tailscale >/dev/null 2>&1; then
    dnf install -y tailscale && systemctl enable --now tailscaled
  fi
  command -v tailscale >/dev/null 2>&1 || return 1
  systemctl is-active -q tailscaled || systemctl enable --now tailscaled
  AUTH_KEY=\$(aws ssm get-parameter --name $SSM_AUTH_KEY_PATH --with-decryption --query Parameter.Value --output text --region $REGION) || AUTH_KEY=""
  [ -n "\$AUTH_KEY" ] || return 1
  # The key is on this command line and in tailscale's own messages only;
  # the output is scrubbed of it before it reaches the log and the console.
  out=\$(tailscale up --authkey "\$AUTH_KEY" --advertise-routes=$ADVERTISE_ROUTES --accept-dns=false 2>&1)
  rc=\$?
  [ -z "\$out" ] || echo "\${out//"\$AUTH_KEY"/[redacted]}"
  AUTH_KEY=""
  out=""
  [ "\$rc" -eq 0 ] || return 1
  for ready in \$(seq 1 "\$READY_ATTEMPTS"); do
    if node_ready; then
      return 0
    fi
    sleep "\$READY_SLEEP"
  done
  echo "tailscale up returned, but the node is not online with its routes advertised"
  return 1
}

# Every pass that ends by completing the hook joins first, and completes it
# CONTINUE only once the node is online with its routes; a pass that cannot
# join within its budget ABANDONs the action, so Auto Scaling replaces the
# instance instead of putting a router that routes nothing in service.
DEADLINE=\$((SECONDS + BUDGET))
attempt=0
while [ "\$SECONDS" -lt "\$DEADLINE" ]; do
  attempt=\$((attempt + 1))
  if join_tailnet; then
    sign_host_cert
    complete_hook CONTINUE
    touch "\$MARKER"
    echo "\$(date -u '+%Y-%m-%dT%H:%M:%SZ') joined + hook completed"
    exit 0
  fi
  echo "attempt \$attempt failed; retrying in \${RETRY_SLEEP}s"
  sleep "\$RETRY_SLEEP"
done
complete_hook ABANDON
echo "tailscale join failed after \$attempt attempts; hook abandoned"
exit 1
EOF
  chmod 0755 "$ROOT/usr/local/sbin/tailscale-join.sh"
}

# ── SSH login lockdown — whenever ANY login path is configured ─────────
#
# ssh.go's certificates and opkssh.go's AuthorizedKeysCommand are two
# independent login paths. Either one alone, or both, makes this router
# an SSH host, and every SSH host gets the same lockdown: no static keys,
# no passwords, sshd off the primary interface's firewalld zone (SSH over
# tailscale0 only), and each login logged. Neither path owns it, so
# dropping one path never loosens the other's.

ssh_login_enabled() {
  [ "${SSH_USER_CA:-false}" = "true" ] || [ "${OPKSSH:-false}" = "true" ]
}

setup_ssh_login() {
  mkdir -p "$ROOT/etc/ssh/sshd_config.d"
  cat >"$ROOT/etc/ssh/sshd_config.d/10-ssh-login.conf" <<'EOF'
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
AuthorizedKeysFile none
LogLevel VERBOSE
EOF
  chmod 0600 "$ROOT/etc/ssh/sshd_config.d/10-ssh-login.conf"
}

# ── SSH user certificates (ssh.go) — additive, never touched by opkssh ─

setup_ssh_user_ca() {
  mkdir -p "$ROOT/etc/ssh/sshd_config.d"
  cat >"$ROOT/etc/ssh/sshd_config.d/10-user-ca.conf" <<'EOF'
TrustedUserCAKeys /etc/ssh/trusted-user-ca-keys.pub
AuthorizedPrincipalsFile /etc/ssh/authorized_principals/%u
EOF
  chmod 0600 "$ROOT/etc/ssh/sshd_config.d/10-user-ca.conf"

  install -m 0644 "$CONF_DIR/trusted-user-ca-keys.pub" "$ROOT/etc/ssh/trusted-user-ca-keys.pub"

  mkdir -p "$ROOT/etc/ssh/authorized_principals"
  if [ -d "$CONF_DIR/authorized_principals" ]; then
    local f
    for f in "$CONF_DIR"/authorized_principals/*; do
      [ -e "$f" ] || continue
      install -m 0644 "$f" "$ROOT/etc/ssh/authorized_principals/$(basename "$f")"
    done
  fi
}

# ── opkssh (opkssh.go) — additive OIDC sign-in via AuthorizedKeysCommand
#
# This OWNS the install steps rather than running opkssh's upstream
# scripts/install-linux.sh: that script's determine_linux_type() only
# recognizes /etc/redhat-release, /etc/debian_version, /etc/arch-release
# or an ID_LIKE=*suse os-release — AL2023 has none of these (ID=amzn,
# ID_LIKE=fedora, no /etc/redhat-release), so it fails "Unsupported OS
# type" on every AL2023 host, on every version through opkssh's own main
# branch as of this fix (checked; no upstream release recognizes AL2023
# — see CHANGELOG.md and docs/safety.md). The steps below are exactly
# what that script does for a redhat-family host — AL2023 is one —
# skipping only its OS-detection branch and its HOME_POLICY-true path,
# which this router never uses.
setup_opkssh() {
  local d c
  d="$ROOT/tmp/opkssh-install"
  c="$ROOT/etc/ssh/sshd_config.d/60-opk-ssh.conf"
  mkdir -p "$d"

  fail() {
    log "opkssh $1 fail"
    rm -f "$c"
  }

  pkg_remove ec2-instance-connect

  if ! fetch_verify "$OPKSSH_ARTIFACT_URL" "$d/opkssh" "$OPKSSH_ARTIFACT_SHA256"; then
    fail "checksum"
    return 0
  fi

  if ! fetch_verify "$OPKSSH_SELINUX_URL" "$d/opkssh.te" "$OPKSSH_SELINUX_SHA256"; then
    fail "checksum"
    return 0
  fi

  ensure_user_group opksshuser opksshuser

  mkdir -p "$ROOT/usr/local/bin"
  install -m 0755 "$d/opkssh" "$ROOT/usr/local/bin/opkssh"
  own root:opksshuser "$ROOT/usr/local/bin/opkssh"

  if [ "$(selinux_status)" != "Disabled" ]; then
    if ! selinux_load_module "$d/opkssh.te"; then
      fail "selinux"
      return 0
    fi
  fi

  mkdir -p "$ROOT/etc/opk"
  own root:opksshuser "$ROOT/etc/opk"
  chmod 0750 "$ROOT/etc/opk"

  : >"$ROOT/etc/opk/providers"
  : >"$ROOT/etc/opk/auth_id"
  [ -f "$CONF_DIR/opkssh-providers" ] && cat "$CONF_DIR/opkssh-providers" >>"$ROOT/etc/opk/providers"
  [ -f "$CONF_DIR/opkssh-auth_id" ] && cat "$CONF_DIR/opkssh-auth_id" >>"$ROOT/etc/opk/auth_id"
  own root:opksshuser "$ROOT/etc/opk/providers"
  own root:opksshuser "$ROOT/etc/opk/auth_id"
  chmod 0640 "$ROOT/etc/opk/providers" "$ROOT/etc/opk/auth_id"

  # --no-home-policy, structurally: this script never writes
  # /etc/sudoers.d/opkssh at all — there is no flag to get this wrong,
  # unlike install-linux.sh's own --no-home-policy which still has to
  # assert the file it might otherwise create was not created.
  cat >"$c" <<'EOF'
AuthorizedKeysCommand /usr/local/bin/opkssh verify %u %k %t
AuthorizedKeysCommandUser opksshuser
EOF

  mkdir -p "$ROOT/var/log"
  : >>"$ROOT/var/log/opkssh.log"
  own root:opksshuser "$ROOT/var/log/opkssh.log"
  chmod 0660 "$ROOT/var/log/opkssh.log"
  echo "$(date -u '+%Y-%m-%dT%H:%M:%SZ') installed opkssh $("$ROOT/usr/local/bin/opkssh" --version 2>&1)" >>"$ROOT/var/log/opkssh.log"

  if sshd_check; then
    svc_reload_or_restart sshd
    log "opkssh installed"
  else
    log "sshd -t failed"
    rm -f "$c"
  fi
}

# ── SSH host certificates (hostcert.go) — additive, sshd keeps ─────────
# serving the plain host key either way
#
# truvity/openbao's cmd/openbao-hostcert does the actual OpenBAO login
# and signing: once as soon as the router is on the tailnet
# (openbao-hostcert-boot.sh, called by tailscale-join.sh), then on a
# timer; this function's only job is getting it
# installed, configured and enabled, fail-closed the same way
# setup_opkssh is: a bad checksum or a failing sshd -t leaves the
# certificate path untouched and does not stop the router from working
# otherwise.
setup_hostcert() {
  local d c archive ca_cert_line
  d="$ROOT/tmp/hostcert-install"
  c="$ROOT/etc/ssh/sshd_config.d/70-hostcert.conf"
  mkdir -p "$d"

  fail() {
    log "hostcert $1 fail"
    rm -f "$c"
  }

  # Only one architecture is ever downloaded: this package's own AMI is
  # always arm64 (router.go's LookupAmi) — HOST_CERT_ARTIFACT_SHA256 is
  # already the resolved digest for it, computed Go-side
  # (hostcert.go's hostCertArtifactSHA256), not a map read here.
  archive="openbao-hostcert_${HOST_CERT_ARTIFACT_VERSION}_linux_arm64.tar.gz"
  if ! fetch_verify \
    "https://github.com/truvity/openbao/releases/download/v${HOST_CERT_ARTIFACT_VERSION}/${archive}" \
    "$d/$archive" "$HOST_CERT_ARTIFACT_SHA256"; then
    fail "checksum"
    return 0
  fi

  mkdir -p "$ROOT/usr/local/bin"
  if ! extract_binary "$d/$archive" "$ROOT/usr/local/bin" openbao-hostcert; then
    fail "extract"
    return 0
  fi
  chmod 0755 "$ROOT/usr/local/bin/openbao-hostcert"

  mkdir -p "$ROOT/etc/openbao-hostcert"
  chmod 0700 "$ROOT/etc/openbao-hostcert"

  # The OpenBAO server's CA bundle, when HostCert.CABundle staged one —
  # copied to its final location, never referenced in place, the same
  # convention ssh.go's trusted-user-ca-keys.pub follows.
  ca_cert_line=""
  if [ -f "$CONF_DIR/hostcert-ca.pem" ]; then
    install -m 0644 "$CONF_DIR/hostcert-ca.pem" "$ROOT/etc/openbao-hostcert/ca.pem"
    ca_cert_line="OPENBAO_HOSTCERT_CA_CERT=/etc/openbao-hostcert/ca.pem"
  fi

  # Renamed from this script's own HOST_CERT_* names (router.env) to the
  # OPENBAO_HOSTCERT_* names the binary itself reads
  # (cmd/openbao-hostcert/main.go) — two different files because
  # router.env is cloud-init's, written once at boot, and this one is
  # what the SYSTEMD SERVICE reads every run, on its own schedule, long
  # after cloud-init is done. OPENBAO_HOSTCERT_PRINCIPALS is
  # deliberately absent: openbao-hostcert-run.sh (below) supplies
  # --principal itself, fresh, every run.
  cat >"$ROOT/etc/openbao-hostcert/hostcert.env" <<EOF
OPENBAO_HOSTCERT_ADDRESS=$HOST_CERT_ADDRESS
OPENBAO_HOSTCERT_NAMESPACE=$HOST_CERT_NAMESPACE
OPENBAO_HOSTCERT_AUTH_MOUNT=$HOST_CERT_AUTH_MOUNT
OPENBAO_HOSTCERT_AUTH_ROLE=$HOST_CERT_AUTH_ROLE
OPENBAO_HOSTCERT_SERVER_ID_HEADER=$HOST_CERT_SERVER_ID_HEADER
OPENBAO_HOSTCERT_SSH_MOUNT=$HOST_CERT_SSH_MOUNT
OPENBAO_HOSTCERT_SSH_ROLE=$HOST_CERT_SSH_ROLE
OPENBAO_HOSTCERT_PRINCIPAL_PATTERNS=$HOST_CERT_PRINCIPAL_PATTERNS
OPENBAO_HOSTCERT_PUBLIC_KEY=/etc/ssh/ssh_host_ed25519_key.pub
OPENBAO_HOSTCERT_CERT_PATH=/etc/ssh/ssh_host_ed25519_key-cert.pub
OPENBAO_HOSTCERT_RELOAD_CMD=systemctl reload sshd
$ca_cert_line
EOF
  chmod 0600 "$ROOT/etc/openbao-hostcert/hostcert.env"

  # The wrapper every run actually execs: it derives THIS router's own
  # tailnet hostname fresh, every time, from `tailscale status` — never
  # a value baked in at cloud-init time, which cannot know what
  # hostname a not-yet-launched instance will get. No new package:
  # grep/sed are already on AL2023, and `tailscale` is this package's
  # own reason to exist. --peers=false keeps "DNSName" to exactly one
  # match (this router's own), so the grep needs no JSON parser.
  mkdir -p "$ROOT/usr/local/sbin"
  cat >"$ROOT/usr/local/sbin/openbao-hostcert-run.sh" <<'EOF'
#!/bin/bash
set -uo pipefail
PRINCIPAL=$(tailscale status --peers=false --json 2>/dev/null \
  | grep -o '"DNSName": *"[^"]*"' | head -1 | sed -E 's/.*"DNSName": *"([^"]*)".*/\1/; s/\.$//')
if [ -z "$PRINCIPAL" ]; then
  echo "openbao-hostcert-run: tailscale status gave no DNSName (not joined yet?)" >&2
  exit 1
fi
exec /usr/local/bin/openbao-hostcert --principal "$PRINCIPAL"
EOF
  chmod 0755 "$ROOT/usr/local/sbin/openbao-hostcert-run.sh"

  # The first certificate, signed at boot rather than on the timer's
  # first tick (OnBootSec=5min plus up to 10 minutes of jitter, during
  # which a client that trusts routers by @cert-authority alone refuses
  # this one). tailscale-join.sh runs it right after `tailscale up`
  # (openbao-hostcert-run.sh needs the tailnet name, which does not
  # exist before the join) and before it completes the lifecycle action.
  # It runs the wrapper directly, not `systemctl start
  # openbao-hostcert.service`: that unit is ordered after
  # tailscale-join.service, so starting it from inside the join would
  # wait on the join itself. Bounded (ATTEMPTS tries of TIMEOUT seconds,
  # BACKOFF seconds more before each retry) and fail-safe: a failure is
  # logged, sshd keeps its plain host key, the timer retries, and this
  # script still exits 0, so it never fails or holds up the join.
  cat >"$ROOT/usr/local/sbin/openbao-hostcert-boot.sh" <<'EOF'
#!/bin/bash
set -uo pipefail
ENV_FILE=/etc/openbao-hostcert/hostcert.env
DROP_IN=/etc/ssh/sshd_config.d/70-hostcert.conf
RUN=/usr/local/sbin/openbao-hostcert-run.sh
PUSH=/usr/local/sbin/openbao-hostcert-push.sh
ATTEMPTS=3
TIMEOUT=45
BACKOFF=5
log() { echo "$(date -u '+%Y-%m-%dT%H:%M:%SZ') openbao-hostcert-boot: $*"; }
# The sign result to the metrics endpoint (hostcert.go HostCertMetrics): once,
# after the last attempt, never inside an attempt's timeout, and bounded and
# fail-safe like everything here. A router without the push has no such file.
push() {
  [ -x "$PUSH" ] || return 0
  timeout 40 "$PUSH" "$1" || true
}
# No drop-in: setup_hostcert rolled back (sshd -t failed), and sshd
# would not serve a certificate anyway.
if [ ! -f "$DROP_IN" ] || [ ! -r "$ENV_FILE" ]; then
  log "skipped: the host certificate is not configured"
  exit 0
fi
# The service's EnvironmentFile, read as systemd reads it: one
# KEY=value per line, the value verbatim (the reload command has
# spaces), never evaluated by a shell.
while IFS= read -r line || [ -n "$line" ]; do
  case "$line" in
    OPENBAO_HOSTCERT_*=*) export "${line%%=*}=${line#*=}" ;;
  esac
done <"$ENV_FILE"
for attempt in $(seq 1 "$ATTEMPTS"); do
  if timeout "$TIMEOUT" "$RUN"; then
    log "host certificate signed at boot (attempt $attempt/$ATTEMPTS)"
    push 0
    exit 0
  fi
  log "attempt $attempt/$ATTEMPTS failed"
  if [ "$attempt" -lt "$ATTEMPTS" ]; then
    sleep $((attempt * BACKOFF))
  fi
done
log "host certificate NOT signed at boot; sshd serves the plain host key until openbao-hostcert.timer renews it"
push 1
exit 0
EOF
  chmod 0755 "$ROOT/usr/local/sbin/openbao-hostcert-boot.sh"

  # The systemd unit content lives here, not a second checksummed
  # download: two small, static files, reviewed the same way every
  # other line in this script is, at this script's own release cadence
  # — see hostcert.go's own doc comment for why.
  mkdir -p "$ROOT/etc/systemd/system"
  cat >"$ROOT/etc/systemd/system/openbao-hostcert.service" <<'EOF'
[Unit]
Description=Renew this router's SSH host certificate from OpenBAO
After=network-online.target tailscale-join.service
Wants=network-online.target

[Service]
Type=oneshot
EnvironmentFile=/etc/openbao-hostcert/hostcert.env
ExecStart=/usr/local/sbin/openbao-hostcert-run.sh
User=root
Group=root
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/etc/ssh
PrivateTmp=yes
EOF

  cat >"$ROOT/etc/systemd/system/openbao-hostcert.timer" <<'EOF'
[Unit]
Description=Periodic SSH host-certificate renewal (openbao-hostcert)

[Timer]
OnBootSec=5min
OnUnitActiveSec=12h
RandomizedDelaySec=10min
Persistent=true
Unit=openbao-hostcert.service

[Install]
WantedBy=timers.target
EOF

  if [ -n "${HOST_CERT_METRICS_URL:-}" ]; then
    setup_hostcert_metrics
  fi

  cat >"$c" <<'EOF'
HostCertificate /etc/ssh/ssh_host_ed25519_key-cert.pub
EOF

  if sshd_check; then
    svc_enable_now openbao-hostcert.timer
    log "hostcert installed"
  else
    log "sshd -t failed"
    rm -f "$c"
  fi
}

# ── The sign result, pushed to a metrics endpoint (hostcert.go) ────────
# Called by setup_hostcert when HostCertMetrics is set. After EVERY sign
# attempt (openbao-hostcert.service's ExecStopPost, and the boot signer's
# last attempt) openbao-hostcert-push.sh POSTs the result and the
# certificate's dates to the endpoint, in the Prometheus text format, with
# the router's own bearer token read from SSM. Best-effort by construction:
# every step is bounded, every failure is logged and ignored, and it never
# changes the sign step's own exit status (it runs AFTER the sign, from
# ExecStopPost with a "-" prefix, and from the boot signer behind "|| true").
# The token is read at every push and never written to disk.
setup_hostcert_metrics() {
  local state ca_line
  state="$ROOT/var/lib/openbao-hostcert"
  mkdir -p "$state"
  chmod 0700 "$state"

  # When this instance set the renewal up: the age a router that never
  # signs is held to (a replaced instance starts its own clock). Written
  # once; cloud-init runs this script once per instance.
  if [ ! -s "$state/installed" ]; then
    date +%s >"$state/installed"
  fi

  ca_line=""
  if [ -f "$ROOT/etc/openbao-hostcert/ca.pem" ]; then
    ca_line="METRICS_CA_CERT=/etc/openbao-hostcert/ca.pem"
  fi

  cat >"$ROOT/etc/openbao-hostcert/metrics.env" <<EOF
METRICS_URL=$HOST_CERT_METRICS_URL
METRICS_TOKEN_SSM_PATH=$HOST_CERT_METRICS_TOKEN_SSM_PATH
METRICS_ENV=$HOST_CERT_METRICS_ENV
METRICS_TAILNET=$HOST_CERT_METRICS_TAILNET
METRICS_REGION=$REGION
$ca_line
EOF
  chmod 0600 "$ROOT/etc/openbao-hostcert/metrics.env"

  cat >"$ROOT/usr/local/sbin/openbao-hostcert-push.sh" <<'EOF'
#!/bin/bash
# openbao-hostcert-push.sh [0|nonzero]: push one host-certificate sign result
# (0 = signed; no argument: systemd's $SERVICE_RESULT from ExecStopPost).
# Always exits 0; see router-setup.sh's setup_hostcert_metrics.
set -uo pipefail
ENV_FILE=/etc/openbao-hostcert/metrics.env
STATE_DIR=/var/lib/openbao-hostcert
CERT=/etc/ssh/ssh_host_ed25519_key-cert.pub
log() { echo "$(date -u '+%Y-%m-%dT%H:%M:%SZ') openbao-hostcert-push: $*"; }
# A label value: nothing but a plain token's characters.
clean() { printf '%s' "$1" | tr -cd 'A-Za-z0-9._:-'; }
num() { case "$1" in '' | *[!0-9]*) echo "" ;; *) echo "$1" ;; esac; }

push() {
  local rc success now last_success installed expiry valid instance host token labels body code
  local imds line
  local ca_arg=()
  if [ $# -ge 1 ]; then
    rc="$1"
  elif [ "${SERVICE_RESULT:-}" = "success" ]; then
    rc=0
  else
    rc=1
  fi
  success=0
  [ "$rc" = "0" ] && success=1

  METRICS_URL="" METRICS_TOKEN_SSM_PATH="" METRICS_ENV="" METRICS_TAILNET="" METRICS_REGION="" METRICS_CA_CERT=""
  if [ ! -r "$ENV_FILE" ]; then
    log "skipped: the sign-result push is not configured"
    return 0
  fi
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
      METRICS_*=*) printf -v "${line%%=*}" '%s' "${line#*=}" ;;
    esac
  done <"$ENV_FILE"

  now=$(date +%s)

  # The last success is state, not a measurement: it is written when a sign
  # succeeds and re-sent with every later push.
  mkdir -p "$STATE_DIR" 2>/dev/null
  if [ "$success" = "1" ]; then
    printf '%s\n' "$now" >"$STATE_DIR/last-success.tmp" 2>/dev/null \
      && mv -f "$STATE_DIR/last-success.tmp" "$STATE_DIR/last-success" 2>/dev/null
  fi
  last_success=$(num "$(cat "$STATE_DIR/last-success" 2>/dev/null)")
  installed=$(num "$(cat "$STATE_DIR/installed" 2>/dev/null)")

  # The end of the certificate now on disk, from `ssh-keygen -L`:
  # "Valid: from 2026-12-01T10:00:00 to 2026-12-02T10:00:00" (UTC here).
  expiry=""
  if [ -r "$CERT" ]; then
    valid=$(TZ=UTC ssh-keygen -L -f "$CERT" 2>/dev/null \
      | sed -n 's/^[[:space:]]*Valid: from [^ ]* to \([^ ]*\)[[:space:]]*$/\1/p' | head -1)
    if [ -n "$valid" ]; then
      expiry=$(num "$(TZ=UTC date -d "$valid" +%s 2>/dev/null)")
    fi
  fi

  imds=$(curl -s -m 3 -X PUT "http://169.254.169.254/latest/api/token" -H "X-aws-ec2-metadata-token-ttl-seconds: 60" 2>/dev/null)
  instance=$(curl -s -m 3 -H "X-aws-ec2-metadata-token: $imds" http://169.254.169.254/latest/meta-data/instance-id 2>/dev/null)
  instance=$(clean "$instance")
  host=$(tailscale status --peers=false --json 2>/dev/null \
    | grep -o '"DNSName": *"[^"]*"' | head -1 | sed -E 's/.*"DNSName": *"([^"]*)".*/\1/; s/\.$//')
  host=$(clean "$host")
  labels="env=\"$(clean "$METRICS_ENV")\",tailnet=\"$(clean "$METRICS_TAILNET")\",instance=\"${instance:-unknown}\",hostname=\"${host:-unknown}\""

  body="router_hostcert_sign_success{$labels} $success"$'\n'
  [ -n "$last_success" ] && body+="router_hostcert_last_success_timestamp_seconds{$labels} $last_success"$'\n'
  [ -n "$expiry" ] && body+="router_hostcert_expiry_timestamp_seconds{$labels} $expiry"$'\n'
  [ -n "$installed" ] && body+="router_hostcert_installed_timestamp_seconds{$labels} $installed"$'\n'

  token=$(timeout 15 aws ssm get-parameter --name "$METRICS_TOKEN_SSM_PATH" --with-decryption \
    --query Parameter.Value --output text --region "$METRICS_REGION" 2>/dev/null) || token=""
  if [ -z "$token" ] || [ "$token" = "None" ]; then
    log "not pushed: the bearer token could not be read from SSM"
    return 0
  fi

  [ -n "$METRICS_CA_CERT" ] && ca_arg=(--cacert "$METRICS_CA_CERT")

  # The token goes in through a header file descriptor, never an argument
  # (a process list would show it).
  code=$(timeout 20 curl -s -m 15 --connect-timeout 5 "${ca_arg[@]}" -o /dev/null -w '%{http_code}' \
    -X POST -H @<(printf 'Authorization: Bearer %s\n' "$token") --data-binary "$body" "$METRICS_URL" 2>/dev/null) || code="${code:-000}"
  case "$code" in
    2??) log "pushed: signed=$success http=$code" ;;
    *) log "push failed: http=${code:-000}" ;;
  esac
  return 0
}

push "$@" || true
exit 0
EOF
  chmod 0755 "$ROOT/usr/local/sbin/openbao-hostcert-push.sh"

  # After the sign, whatever its result: ExecStopPost runs after a failed
  # ExecStart too, and "-" ignores its own failure. StateDirectory is the
  # one writable path the sandboxed unit needs.
  cat >>"$ROOT/etc/systemd/system/openbao-hostcert.service" <<'EOF'
StateDirectory=openbao-hostcert
StateDirectoryMode=0700
ExecStopPost=-/usr/local/sbin/openbao-hostcert-push.sh
EOF
}

# ── main ───────────────────────────────────────────────────────────────

main() {
  # shellcheck disable=SC1091
  source "$CONF_DIR/router.env"

  setup_swap

  write_static_files
  write_join_script

  if ssh_login_enabled; then
    setup_ssh_login
  fi

  if [ "${SSH_USER_CA:-false}" = "true" ]; then
    setup_ssh_user_ca
  fi

  sed -i -E 's/^(server|pool|peer) /# &/' "$ROOT/etc/chrony.conf" 2>/dev/null || true
  svc_enable_now chronyd
  svc_restart chronyd
  time_step || true

  sysctl_apply

  svc_enable_now auditd

  mkdir -p "$ROOT/var/log/journal"
  svc_restart systemd-journald

  sed -i 's/apply_updates = no/apply_updates = yes/' "$ROOT/etc/dnf/automatic.conf" 2>/dev/null || true
  svc_enable_now dnf-automatic-install.timer

  svc_enable_now firewalld
  fw --permanent --zone=public --add-interface="$PRIMARY_INTERFACE"
  fw --permanent --zone=public --add-port="$WIREGUARD_PORT"/udp
  fw --permanent --zone=public --add-masquerade
  fw --permanent --zone=trusted --add-interface=tailscale0
  if ssh_login_enabled; then
    fw --permanent --zone=public --remove-service=ssh
  fi
  fw --reload

  if ssh_login_enabled; then
    sshd_check
  fi

  if [ "${OPKSSH:-false}" = "true" ]; then
    setup_opkssh
  fi

  if [ "${HOST_CERT:-false}" = "true" ]; then
    setup_hostcert
  fi

  log "done"
}

if [ "${ROUTER_SETUP_SOURCE_ONLY:-}" != "1" ]; then
  main "$@"
fi
