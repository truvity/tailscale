#!/bin/bash
# router-setup.sh — the Tailscale subnet router's setup logic: a swap
# file when the disk has room, chrony, audit rules, persistent and
# size-capped journald, sshd hardening, the tailnet repo and
# join unit, optional SSH user-certificate login (ssh.go), optional
# opkssh OIDC sign-in (opkssh.go) — either of which gets the SSH login
# lockdown — and optional SSH host certificates via truvity/openbao's
# cmd/openbao-hostcert (hostcert.go): signed once as soon as the router
# is on the tailnet, then renewed by a timer — or, with SSH_OFF, no SSH at
# all: sshd and ec2-instance-connect gone.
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
# names, the accepted routes) and feature flags (SSH_USER_CA, OPKSSH,
# HOST_CERT, SSH_OFF) come from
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
# svc_disable_now stops and disables units; a unit that does not exist
# (sshd.socket on an image that has none) is not an error.
svc_disable_now() { systemctl disable --now "$@" 2>/dev/null || true; }
# svc_mask keeps anything — cloud-init, a socket, an admin — from starting
# the units again.
svc_mask() { systemctl mask "$@"; }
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
# extract_zip_member writes member $2 of zip $1 to the file $3. Stubbed
# by a test for the same reason as extract_binary.
extract_zip_member() {
  unzip -p "$1" "$2" >"$3"
}
# metadata reads one instance metadata path (IMDSv2); short_hostname is
# the name the router has on the tailnet. Functions so a test, which has
# no instance metadata, can answer for them.
metadata() {
  local token
  token=$(curl -sf -m 5 -X PUT "http://169.254.169.254/latest/api/token" -H "X-aws-ec2-metadata-token-ttl-seconds: 60") || return 1
  curl -sf -m 5 -H "X-aws-ec2-metadata-token: $token" "http://169.254.169.254/latest/meta-data/$1"
}
short_hostname() { hostname -s; }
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
  # With ACCEPT_ROUTES the router also accepts the tailnet's routes, and a
  # node is ready only once its preferences say so (RouteAll).
  local up_flags="--advertise-routes=$ADVERTISE_ROUTES --accept-dns=false" route_all=0
  if accept_routes_enabled; then
    up_flags="$up_flags --accept-routes"
    route_all=1
  fi
  # $REGION/$ASG_NAME/$LIFECYCLE_HOOK_NAME/$SSM_AUTH_KEY_PATH/
  # $ADVERTISE_ROUTES (and the two locals above) are substituted NOW, from
  # router.env; every other $-prefixed name here is backslash-escaped so it
  # reaches the written file literally and is evaluated at JOIN time instead.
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
# preferences advertise every route in ADVERTISE_ROUTES (and, on a router
# with ACCEPT_ROUTES, accept the tailnet's routes). Prints nothing of the
# status or the preferences (the preferences hold the node key).
node_ready() {
  tailscale status --json 2>/dev/null | python3 -c '
import json, sys
st = json.load(sys.stdin)
sys.exit(0 if st.get("BackendState") == "Running" and (st.get("Self") or {}).get("Online") else 1)
' || return 1
  tailscale debug prefs 2>/dev/null | python3 -c '
import ipaddress, json, sys
prefs = json.load(sys.stdin)
want = {ipaddress.ip_network(r, strict=False) for r in sys.argv[1].split(",")}
have = {ipaddress.ip_network(r, strict=False) for r in (prefs.get("AdvertiseRoutes") or [])}
route_all = sys.argv[2] != "1" or prefs.get("RouteAll") is True
sys.exit(0 if want <= have and route_all else 1)
' "$ADVERTISE_ROUTES" "$route_all"
}

# take_routes: on a router with ACCEPT_ROUTES, its source/destination check
# off, its own VPC kept off the tailnet and, when it is going into service,
# the VPC's routes to the accepted ranges pointed at it
# (tailscale-vpc-routes.sh). Before the lifecycle action completes, so the
# router a refresh launches owns the routes before the old one ends. A
# router without ACCEPT_ROUTES has no such script.
take_routes() {
  [ -x /usr/local/sbin/tailscale-vpc-routes.sh ] || return 0
  /usr/local/sbin/tailscale-vpc-routes.sh takeover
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
  out=\$(tailscale up --authkey "\$AUTH_KEY" $up_flags 2>&1)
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
  if join_tailnet && take_routes; then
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

# ── Leaving the tailnet when the router leaves service ───────────────
#
# A router's key is ephemeral, but Tailscale removes an ephemeral node
# only some time after it goes offline. Until then the
# node stays in the device list, offline, still advertising its routes,
# and an alert on offline routers cannot tell it from a router that
# died. Two kinds of router leave service on purpose, and both power the
# instance off: one stopped into the warm pool after its launch pass,
# and one a refresh or a scale-in terminates. tailscale-leave.service
# logs such a router out as it stops, and a logged-out ephemeral node is
# removed from the tailnet at once. Its next start into service joins
# again, as every boot does (tailscale-join.sh).
#
# Only a power-off leaves. A reboot (the nightly update's, or an admin's)
# keeps the node, so its address and name stay the same; a crash or a
# lost instance runs nothing, so the router stays listed offline and
# still pages. The unit is ordered after tailscaled and the network, so
# at shutdown it stops before either: the logout reaches the control
# plane. It never holds the shutdown up for long, and never fails it.
write_leave_script() {
  mkdir -p "$ROOT/usr/local/sbin"
  cat >"$ROOT/usr/local/sbin/tailscale-leave.sh" <<'EOF'
#!/bin/bash
# tailscale-leave.sh: run as tailscale-leave.service stops. Logs this
# router out of the tailnet when the system is powering off, not when it
# reboots. See router-setup.sh, "Leaving the tailnet".
set -uo pipefail
log() { echo "$(date -u '+%Y-%m-%dT%H:%M:%SZ') tailscale-leave: $*"; }
# The shutdown jobs systemd has queued: poweroff.target or halt.target
# for a stop or a termination, reboot.target or kexec.target for a
# reboot. Nothing queued is a stop of this unit alone (an admin's, a
# daemon-reload's): the router is still in service.
jobs=$(systemctl list-jobs --no-legend 2>/dev/null | awk '{print $2}')
if printf '%s\n' "$jobs" | grep -qxE 'reboot\.target|kexec\.target'; then
  log "rebooting: staying on the tailnet"
  exit 0
fi
if ! printf '%s\n' "$jobs" | grep -qxE 'poweroff\.target|halt\.target'; then
  log "not powering off: staying on the tailnet"
  exit 0
fi
if ! command -v tailscale >/dev/null 2>&1; then
  log "no tailscale installed: nothing to leave"
  exit 0
fi
if timeout 30 tailscale logout; then
  log "powering off: logged out, the node is removed from the tailnet"
else
  log "powering off: the logout failed; the node stays listed until Tailscale removes it"
fi
exit 0
EOF
  chmod 0755 "$ROOT/usr/local/sbin/tailscale-leave.sh"

  mkdir -p "$ROOT/etc/systemd/system"
  cat >"$ROOT/etc/systemd/system/tailscale-leave.service" <<'EOF'
[Unit]
Description=Leave the tailnet when the router powers off (warm pool or termination)
Wants=network-online.target
After=network-online.target network.target tailscaled.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/true
ExecStop=/usr/local/sbin/tailscale-leave.sh
TimeoutStopSec=60
StandardOutput=journal+console

[Install]
WantedBy=multi-user.target
EOF
}

# ── Accepted routes (acceptroutes.go) — the VPC reaches tailnet ranges ─
#
# ACCEPT_ROUTES lists ranges other routers advertise on the tailnet that
# the VPC reaches through this router. The join runs `tailscale up
# --accept-routes` (write_join_script); this sets up the rest:
#   - a firewalld policy from the public zone (the VPC side) to the trusted
#     one (tailscale0) that accepts what LOCAL_CIDRS send to ACCEPT_ROUTES,
#     and nothing else;
#   - a second policy, from any zone to the trusted one, that masquerades
#     the same traffic, so the far side sees the router's tailnet address
#     and needs no route back. It is a policy of its own because firewalld
#     refuses masquerade in a policy whose ingress zone has interfaces (the
#     public zone holds the primary interface). Without the masquerade the
#     far router drops the traffic: its peer's allowed IPs are the router's
#     tailnet address only. So a refused rule here stops the setup and
#     removes the join script: the router never completes its lifecycle
#     action, the group abandons it, and the router it was replacing keeps
#     serving;
#   - tailscale-vpc-routes.sh, which the join runs before it completes the
#     lifecycle action (takeover) and a timer runs every minute (repair):
#     the source/destination check off, LOCAL_CIDRS kept on the VPC in the
#     main routing table (tailscaled's routes for them, if the tailnet ever
#     advertised them, would otherwise win: its rule looks up the main table
#     with the default route suppressed), and the routes to ACCEPT_ROUTES in
#     ROUTE_TABLE_IDS pointed at this router: always at takeover, when the
#     router is going into service, and at repair only where a route is a
#     blackhole (its router is gone). The takeover also clamps the MSS of
#     every TCP connection forwarded through tailscale0, both ways, to
#     tailscale0's MTU less 40, and the repair puts the clamp back if it is
#     gone. A host behind a router is not on the tailnet: it offers an MSS
#     for its own link (1460 or more), the other end sends segments larger
#     than tailscale0's 1280, the router drops them, and its "fragmentation
#     needed" may never be acted on, so the connection hangs after the
#     handshake (a TLS server's certificate never arrives). tailscaled
#     itself clamps only in its container image. The clamp is an nftables
#     table of its own, tailscale-vpc-mss, which a firewalld reload leaves
#     alone.
# Default (unset or empty): none of this runs.

accept_routes_enabled() {
  [ -n "${ACCEPT_ROUTES:-}" ]
}

ACCEPT_POLICY=vpc-to-tailnet
MASQUERADE_POLICY=vpc-to-tailnet-nat

# accept_routes_firewall: the two policies. Returns non-zero when firewalld
# refused any of it.
accept_routes_firewall() {
  local src dst failed=0
  fw --permanent --info-policy="$ACCEPT_POLICY" >/dev/null 2>&1 || fw --permanent --new-policy="$ACCEPT_POLICY" || failed=1
  fw --permanent --policy="$ACCEPT_POLICY" --add-ingress-zone=public || failed=1
  fw --permanent --policy="$ACCEPT_POLICY" --add-egress-zone=trusted || failed=1
  fw --permanent --info-policy="$MASQUERADE_POLICY" >/dev/null 2>&1 || fw --permanent --new-policy="$MASQUERADE_POLICY" || failed=1
  fw --permanent --policy="$MASQUERADE_POLICY" --add-ingress-zone=ANY || failed=1
  fw --permanent --policy="$MASQUERADE_POLICY" --add-egress-zone=trusted || failed=1
  for src in ${LOCAL_CIDRS//,/ }; do
    for dst in ${ACCEPT_ROUTES//,/ }; do
      fw --permanent --policy="$ACCEPT_POLICY" --add-rich-rule="rule family=ipv4 source address=$src destination address=$dst accept" || failed=1
      fw --permanent --policy="$MASQUERADE_POLICY" --add-rich-rule="rule family=ipv4 source address=$src destination address=$dst masquerade" || failed=1
    done
  done
  return "$failed"
}

setup_accept_routes() {
  if ! accept_routes_firewall; then
    log "accepted routes: firewalld refused a rule; this router will not join"
    rm -f "$ROOT/usr/local/sbin/tailscale-join.sh"
    exit 1
  fi

  mkdir -p "$ROOT/usr/local/sbin"
  # $REGION/$ACCEPT_ROUTES/$ROUTE_TABLE_IDS/$LOCAL_CIDRS/$PRIMARY_INTERFACE
  # are substituted NOW; every other $ is escaped and evaluated at run time.
  cat >"$ROOT/usr/local/sbin/tailscale-vpc-routes.sh" <<EOF
#!/bin/bash
# tailscale-vpc-routes.sh takeover|repair: see router-setup.sh, "Accepted
# routes". Logs to the journal and the serial console; prints no credential
# (the instance metadata token stays in a variable).
set -uo pipefail
MODE="\${1:-repair}"
READY=/run/tailscale-vpc-routes.ready
MTU_FILE=/sys/class/net/tailscale0/mtu
log() { echo "\$(date -u '+%Y-%m-%dT%H:%M:%SZ') tailscale-vpc-routes \$MODE: \$*"; }

TOKEN=\$(curl -sfX PUT "http://169.254.169.254/latest/api/token" -H "X-aws-ec2-metadata-token-ttl-seconds: 300") || TOKEN=""
imds() { curl -sf -H "X-aws-ec2-metadata-token: \$TOKEN" "http://169.254.169.254/latest/meta-data/\$1"; }
INSTANCE_ID=\$(imds instance-id) || INSTANCE_ID=""
MAC=\$(imds mac) || MAC=""
ENI=\$(imds "network/interfaces/macs/\$MAC/interface-id") || ENI=""
# InService for a router going into service; Warmed:* for one entering the
# warm pool, which must not take the routes it is about to stop with.
STATE=\$(imds autoscaling/target-lifecycle-state) || STATE=unknown
if [ -z "\$INSTANCE_ID" ] || [ -z "\$ENI" ]; then
  log "no instance or network interface from the instance metadata"
  exit 1
fi

# keep_local: LOCAL_CIDRS through the VPC's own router, in the main table.
keep_local() {
  local gw cidr
  gw=\$(ip -4 route show default dev $PRIMARY_INTERFACE | awk '{print \$3; exit}')
  [ -n "\$gw" ] || return 1
  for cidr in ${LOCAL_CIDRS//,/ }; do
    ip route replace "\$cidr" via "\$gw" dev $PRIMARY_INTERFACE || return 1
  done
}

# clamp_mss: every SYN forwarded out of or into tailscale0 carries an MSS
# that fits it, so neither end sends a segment the tailnet drops. One nft
# transaction: the table is replaced whole.
clamp_mss() {
  local mtu mss
  mtu=\$(cat "\$MTU_FILE" 2>/dev/null) || return 1
  [ -n "\$mtu" ] && [ "\$mtu" -gt 40 ] 2>/dev/null || return 1
  mss=\$((mtu - 40))
  nft -f - <<NFT
table inet tailscale-vpc-mss
delete table inet tailscale-vpc-mss
table inet tailscale-vpc-mss {
  chain forward {
    type filter hook forward priority mangle; policy accept;
    oifname "tailscale0" tcp flags syn / syn,rst tcp option maxseg size > \$mss tcp option maxseg size set \$mss
    iifname "tailscale0" tcp flags syn / syn,rst tcp option maxseg size > \$mss tcp option maxseg size set \$mss
  }
}
NFT
}

point_here() {
  aws ec2 replace-route --route-table-id "\$1" --destination-cidr-block "\$2" \\
    --network-interface-id "\$ENI" --region $REGION >/dev/null
}

case "\$MODE" in
takeover)
  rm -f "\$READY"
  if ! aws ec2 modify-instance-attribute --instance-id "\$INSTANCE_ID" --no-source-dest-check --region $REGION; then
    log "could not turn the source/destination check off"
    exit 1
  fi
  if ! keep_local; then
    log "could not keep $LOCAL_CIDRS on the VPC"
    exit 1
  fi
  if ! clamp_mss; then
    log "could not clamp the MSS on tailscale0"
    exit 1
  fi
  if [ "\$STATE" != InService ]; then
    log "target state \$STATE: the routes stay with the routers in service"
    exit 0
  fi
  for rt in ${ROUTE_TABLE_IDS//,/ }; do
    for cidr in ${ACCEPT_ROUTES//,/ }; do
      if ! point_here "\$rt" "\$cidr"; then
        log "could not point \$cidr in \$rt at \$ENI"
        exit 1
      fi
    done
  done
  touch "\$READY"
  log "routes to $ACCEPT_ROUTES point at \$ENI"
  ;;
repair)
  # Only a router whose takeover succeeded this boot, and is in service.
  [ -f "\$READY" ] && [ "\$STATE" = InService ] || exit 0
  keep_local || log "could not keep $LOCAL_CIDRS on the VPC"
  nft list table inet tailscale-vpc-mss >/dev/null 2>&1 || {
    if clamp_mss; then log "the MSS clamp was gone; put back"; else log "could not clamp the MSS on tailscale0"; fi
  }
  aws ec2 describe-route-tables --route-table-ids ${ROUTE_TABLE_IDS//,/ } --region $REGION --output json |
    python3 -c '
import json, sys
want = set(sys.argv[1].split(","))
for t in json.load(sys.stdin).get("RouteTables") or []:
    for r in t.get("Routes") or []:
        if r.get("DestinationCidrBlock") in want and r.get("State") == "blackhole":
            print(t["RouteTableId"], r["DestinationCidrBlock"])
' "$ACCEPT_ROUTES" |
    while read -r rt cidr; do
      if point_here "\$rt" "\$cidr"; then
        log "\$cidr in \$rt was a blackhole; now points at \$ENI"
      else
        log "could not point \$cidr in \$rt at \$ENI"
      fi
    done
  ;;
*)
  log "unknown mode"
  exit 2
  ;;
esac
EOF
  chmod 0755 "$ROOT/usr/local/sbin/tailscale-vpc-routes.sh"

  mkdir -p "$ROOT/etc/systemd/system"
  cat >"$ROOT/etc/systemd/system/tailscale-vpc-routes.service" <<'EOF'
[Unit]
Description=Repair the VPC routes to the accepted tailnet ranges
After=network-online.target tailscale-join.service
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/tailscale-vpc-routes.sh repair
StandardOutput=journal+console
EOF

  cat >"$ROOT/etc/systemd/system/tailscale-vpc-routes.timer" <<'EOF'
[Unit]
Description=Repair the VPC routes to the accepted tailnet ranges, every minute

[Timer]
OnBootSec=2min
OnUnitActiveSec=1min
Unit=tailscale-vpc-routes.service

[Install]
WantedBy=timers.target
EOF
}

# ── Metrics: the router's own view, pushed (metrics.go) ──────────────
#
# Grafana Alloy, pinned and checksum-verified, runs as its own user. Its
# built-in node exporter reads the host and a textfile directory, into
# which a timer writes tailscaled's user metrics (`tailscale metrics
# write`) every 30 seconds; Alloy pushes both by Prometheus remote write
# to METRICS_URL. The bearer token comes from the SSM parameter
# METRICS_TOKEN_SSM_PATH, read by the router's role at boot and hourly
# into a file only Alloy's group can read; it is never printed. Alloy's
# UI listens on 127.0.0.1 only, and nothing else listens: the router
# opens no port. Every failure here is logged and leaves the router as it
# would be without metrics: the push is an observer, never a reason for
# a router not to route.
metrics_enabled() {
  [ "${METRICS:-false}" = "true" ]
}

setup_metrics() {
  local d archive member ca_block instance_id zone host
  # /var/tmp, not /tmp: /tmp is memory on AL2023, and the archive is
  # over 100 MB on an instance with 1 GiB.
  d="$ROOT/var/tmp/metrics-install"
  archive="alloy-linux-arm64.zip"
  member="alloy-linux-arm64"
  mkdir -p "$d"

  if ! fetch_verify \
    "https://github.com/grafana/alloy/releases/download/v${METRICS_ALLOY_VERSION}/${archive}" \
    "$d/$archive" "$METRICS_ALLOY_SHA256"; then
    rm -rf "$d"
    log "metrics checksum fail"
    return 0
  fi

  mkdir -p "$ROOT/usr/local/bin"
  if ! extract_zip_member "$d/$archive" "$member" "$ROOT/usr/local/bin/alloy"; then
    rm -rf "$d" "$ROOT/usr/local/bin/alloy"
    log "metrics extract fail"
    return 0
  fi
  rm -rf "$d"
  chmod 0755 "$ROOT/usr/local/bin/alloy"

  ensure_user_group alloy alloy
  mkdir -p "$ROOT/etc/alloy" "$ROOT/var/lib/alloy/data" "$ROOT/var/lib/alloy/textfile"
  own root:alloy "$ROOT/etc/alloy"
  chmod 0750 "$ROOT/etc/alloy"
  own alloy:alloy "$ROOT/var/lib/alloy/data"
  chmod 0750 "$ROOT/var/lib/alloy/data"
  chmod 0755 "$ROOT/var/lib/alloy/textfile"

  ca_block=""
  if [ -f "$CONF_DIR/metrics-ca.pem" ]; then
    install -m 0644 "$CONF_DIR/metrics-ca.pem" "$ROOT/etc/alloy/ca.pem"
    ca_block='
    tls_config {
      ca_file = "/etc/alloy/ca.pem"
    }'
  fi

  # The labels every series carries. hostname is the router's name on the
  # tailnet, so a control-plane view of the same device joins on it.
  instance_id=$(metadata instance-id) || instance_id=unknown
  zone=$(metadata placement/availability-zone) || zone=unknown
  host=$(short_hostname) || host=unknown

  cat >"$ROOT/etc/alloy/config.alloy" <<EOF
// Written by router-setup.sh (metrics.go). Host metrics and tailscaled's
// user metrics (the textfile directory), pushed by remote write.
prometheus.exporter.unix "host" {
  textfile {
    directory = "/var/lib/alloy/textfile"
  }
}

prometheus.scrape "host" {
  targets         = prometheus.exporter.unix.host.targets
  forward_to      = [prometheus.remote_write.store.receiver]
  job_name        = "tailscale-router"
  scrape_interval = "60s"
}

prometheus.remote_write "store" {
  external_labels = {
    tailnet           = "$TAILNET",
    hostname          = "$host",
    instance_id       = "$instance_id",
    availability_zone = "$zone",
  }

  endpoint {
    url               = "$METRICS_URL"
    bearer_token_file = "/etc/alloy/token"$ca_block
  }
}
EOF
  own root:alloy "$ROOT/etc/alloy/config.alloy"
  chmod 0640 "$ROOT/etc/alloy/config.alloy"

  # REGION and METRICS_TOKEN_SSM_PATH are substituted now; everything else
  # is escaped and evaluated when the script runs.
  mkdir -p "$ROOT/usr/local/sbin"
  cat >"$ROOT/usr/local/sbin/metrics-token.sh" <<EOF
#!/bin/bash
# metrics-token.sh: the remote write token from SSM into /etc/alloy/token,
# readable by root and the alloy group alone. Prints no token.
set -uo pipefail
TOKEN_FILE=/etc/alloy/token
value=\$(aws ssm get-parameter --name "$METRICS_TOKEN_SSM_PATH" --with-decryption \\
  --query Parameter.Value --output text --region "$REGION" 2>/dev/null) || value=""
if [ -z "\$value" ]; then
  echo "metrics-token: could not read the token parameter; the file is unchanged"
  exit 1
fi
umask 077
tmp=\$(mktemp "\$TOKEN_FILE.XXXXXX") || exit 1
printf '%s' "\$value" >"\$tmp"
value=""
chown root:alloy "\$tmp" && chmod 0640 "\$tmp" && mv -f "\$tmp" "\$TOKEN_FILE"
EOF
  chmod 0755 "$ROOT/usr/local/sbin/metrics-token.sh"

  mkdir -p "$ROOT/etc/systemd/system"
  cat >"$ROOT/etc/systemd/system/alloy.service" <<'EOF'
[Unit]
Description=Grafana Alloy: push this router's metrics
# The token first, when it can be read; Alloy re-reads the file on every
# request, so a token that comes later is still used.
Wants=network-online.target metrics-token.service
After=network-online.target metrics-token.service

[Service]
User=alloy
Group=alloy
Environment=GOMEMLIMIT=100MiB
ExecStart=/usr/local/bin/alloy run --server.http.listen-addr=127.0.0.1:12345 --storage.path=/var/lib/alloy/data --disable-reporting /etc/alloy/config.alloy
Restart=always
RestartSec=10
MemoryMax=200M
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/var/lib/alloy/data
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
EOF

  cat >"$ROOT/etc/systemd/system/metrics-token.service" <<'EOF'
[Unit]
Description=Read the metrics remote write token from SSM
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/metrics-token.sh
StandardOutput=journal+console
EOF

  cat >"$ROOT/etc/systemd/system/metrics-token.timer" <<'EOF'
[Unit]
Description=Read the metrics remote write token at boot and hourly

[Timer]
OnBootSec=30s
OnUnitActiveSec=1h
RandomizedDelaySec=5min
Unit=metrics-token.service

[Install]
WantedBy=timers.target
EOF

  cat >"$ROOT/etc/systemd/system/metrics-tailscaled.service" <<'EOF'
[Unit]
Description=Write tailscaled's user metrics for Alloy's textfile collector
After=tailscaled.service

[Service]
Type=oneshot
ExecStart=/usr/bin/tailscale metrics write /var/lib/alloy/textfile/tailscaled.prom
EOF

  cat >"$ROOT/etc/systemd/system/metrics-tailscaled.timer" <<'EOF'
[Unit]
Description=Write tailscaled's user metrics every 30 seconds

[Timer]
OnBootSec=30s
OnUnitActiveSec=30s
AccuracySec=1s
Unit=metrics-tailscaled.service

[Install]
WantedBy=timers.target
EOF

  svc_enable_now metrics-token.timer
  svc_enable_now metrics-tailscaled.timer
  svc_enable_now alloy.service
  log "metrics: Alloy $METRICS_ALLOY_VERSION pushes to $METRICS_URL"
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

# ── SSH off (SSH_OFF) — no sshd on this router at all ──────────────────
#
# A router with none of the login paths above still runs the image's own
# sshd, and tailscale0 sits in firewalld's trusted zone, so port 22 is open
# over the tailnet; ec2-instance-connect, where the image ships it, adds a
# key-push path to the same daemon. SSH_OFF removes all of it: the package,
# the units (stopped, disabled, masked) and the firewall service. Break-glass
# is replacing the instance. Default (unset or "false"): none of this runs.

ssh_off_enabled() {
  [ "${SSH_OFF:-false}" = "true" ]
}

setup_ssh_off() {
  pkg_remove ec2-instance-connect ec2-instance-connect-selinux
  svc_disable_now sshd.service sshd.socket
  svc_mask sshd.service sshd.socket
  log "ssh off: sshd stopped and masked"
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
ATTEMPTS=3
TIMEOUT=45
BACKOFF=5
log() { echo "$(date -u '+%Y-%m-%dT%H:%M:%SZ') openbao-hostcert-boot: $*"; }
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
    exit 0
  fi
  log "attempt $attempt/$ATTEMPTS failed"
  if [ "$attempt" -lt "$ATTEMPTS" ]; then
    sleep $((attempt * BACKOFF))
  fi
done
log "host certificate NOT signed at boot; sshd serves the plain host key until openbao-hostcert.timer renews it"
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

# ── main ───────────────────────────────────────────────────────────────

main() {
  # shellcheck disable=SC1091
  source "$CONF_DIR/router.env"

  setup_swap

  write_static_files
  write_join_script
  write_leave_script

  if ssh_off_enabled; then
    setup_ssh_off
  fi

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

  svc_enable_now tailscale-leave.service

  mkdir -p "$ROOT/var/log/journal"
  svc_restart systemd-journald

  sed -i 's/apply_updates = no/apply_updates = yes/' "$ROOT/etc/dnf/automatic.conf" 2>/dev/null || true
  svc_enable_now dnf-automatic-install.timer

  svc_enable_now firewalld
  fw --permanent --zone=public --add-interface="$PRIMARY_INTERFACE"
  fw --permanent --zone=public --add-port="$WIREGUARD_PORT"/udp
  fw --permanent --zone=public --add-masquerade
  fw --permanent --zone=trusted --add-interface=tailscale0
  if ssh_login_enabled || ssh_off_enabled; then
    fw --permanent --zone=public --remove-service=ssh
  fi
  if accept_routes_enabled; then
    setup_accept_routes
  fi
  fw --reload
  if accept_routes_enabled; then
    svc_enable_now tailscale-vpc-routes.timer
  fi

  if ssh_login_enabled; then
    sshd_check
  fi

  if [ "${OPKSSH:-false}" = "true" ]; then
    setup_opkssh
  fi

  if [ "${HOST_CERT:-false}" = "true" ]; then
    setup_hostcert
  fi

  if metrics_enabled; then
    setup_metrics
  fi

  log "done"
}

if [ "${ROUTER_SETUP_SOURCE_ONLY:-}" != "1" ]; then
  main "$@"
fi
