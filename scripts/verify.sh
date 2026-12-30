
#!/usr/bin/env bash
set -uo pipefail

TARGET="${TARGET:-your_ssh_user@192.0.2.10}"
KEY="${KEY:-$HOME/.ssh/id_ed25519}"
SSH_SOURCE_IP="${SSH_SOURCE_IP:-192.0.2.20}"
REMOTE_USER="${TARGET%%@*}"
REMOTE_HOME="${REMOTE_HOME:-/home/$REMOTE_USER}"

if [[ "$TARGET" != *@* || -z "$REMOTE_USER" ]]; then
    echo "ERROR: Set TARGET in user@host format."
    exit 1
fi

if [[ ! -r "$KEY" ]]; then
    echo "ERROR: SSH key is not readable: $KEY"
    exit 1
fi

REMOTE_SCRIPT=$(cat <<'REMOTE'
#!/usr/bin/env bash
set -uo pipefail

EXPECTED_SSH_SOURCE="__EXPECTED_SSH_SOURCE__"
EXPECTED_REMOTE_HOME="__EXPECTED_REMOTE_HOME__"

PASS=0
FAIL=0

check() {
    local description="$1"
    shift

    if "$@"; then
        printf '[PASS] %s\n' "$description"
        ((PASS+=1))
    else
        printf '[FAIL] %s\n' "$description"
        ((FAIL+=1))
    fi
}

echo "======================================"
echo " PROJECT 2 SECURITY VERIFICATION"
echo " Target: configured Ubuntu host"
echo "======================================"

echo
echo "1. SSH HARDENING"

SSH_CONFIG=$(/usr/sbin/sshd -T 2>/dev/null)

for setting in \
    "pubkeyauthentication yes" \
    "passwordauthentication no" \
    "kbdinteractiveauthentication no" \
    "permitrootlogin no" \
    "permitemptypasswords no" \
    "loglevel VERBOSE"
do
    if grep -Fxq "$setting" <<< "$SSH_CONFIG"; then
        printf '[PASS] %s\n' "$setting"
        ((PASS+=1))
    else
        printf '[FAIL] %s\n' "$setting"
        ((FAIL+=1))
    fi
done

echo
echo "2. AUDITD"

check "auditd active" systemctl is-active --quiet auditd
check "auditd enabled" systemctl is-enabled --quiet auditd
check "kernel audit enabled" bash -c "auditctl -s | grep -Eq '^enabled [12]$'"

AUDIT_RULES=$(auditctl -l 2>/dev/null)

for rule in identity sshd privileged modules; do
    if grep -qi "$rule" <<< "$AUDIT_RULES"; then
        printf '[PASS] audit rule category: %s\n' "$rule"
        ((PASS+=1))
    else
        printf '[FAIL] audit rule category: %s\n' "$rule"
        ((FAIL+=1))
    fi
done

echo
echo "3. FIREWALL"

check "UFW active" bash -c "ufw status | grep -q 'Status: active'"
check "Incoming default deny" bash -c "ufw status verbose | grep -qi 'deny (incoming)'"
check "Outgoing default deny" bash -c "ufw status verbose | grep -qi 'deny (outgoing)'"
check "Routed forwarding default DROP" grep -Eq '^DEFAULT_FORWARD_POLICY="DROP"$' /etc/default/ufw
check "Attacker SSH rule present" bash -c "ufw status | grep -F \"$EXPECTED_SSH_SOURCE\" | grep -q \"22/tcp\""

echo
echo "4. SYSCTL"

SYSCTL_KEYS=(
    fs.suid_dumpable
    kernel.dmesg_restrict
    kernel.kptr_restrict
    kernel.randomize_va_space
    kernel.yama.ptrace_scope
    net.ipv4.conf.all.accept_source_route
    net.ipv4.conf.all.accept_redirects
    net.ipv4.conf.all.log_martians
    net.ipv4.conf.all.rp_filter
    net.ipv6.conf.all.accept_redirects
)

SYSCTL_VALUES=(0 1 2 2 1 0 0 1 2 0)

for i in "${!SYSCTL_KEYS[@]}"; do
    key="${SYSCTL_KEYS[$i]}"
    expected="${SYSCTL_VALUES[$i]}"
    actual=$(sysctl -n "$key" 2>/dev/null || true)

    if [[ "$actual" == "$expected" ]]; then
        printf '[PASS] %s = %s\n' "$key" "$expected"
        ((PASS+=1))
    else
        printf '[FAIL] %s expected=%s actual=%s\n' "$key" "$expected" "$actual"
        ((FAIL+=1))
    fi
done

echo
echo "5. APPARMOR"

check "AppArmor module enabled" bash -c 'test "$(cat /sys/module/apparmor/parameters/enabled)" = Y'
check "AppArmor service active" systemctl is-active --quiet apparmor
check "rsyslog AppArmor enforced" bash -c 'p=$(pgrep -xo rsyslogd) && grep -q "enforce" "/proc/$p/attr/current"'

echo
echo "6. PERMISSIONS"

check "Cron allowlist contains root only" bash -c 'test "$(cat /etc/cron.allow)" = root'
check "Cron allowlist mode 0640" bash -c 'test "$(stat -c %a /etc/cron.allow)" = 640'
check "Cron allowlist owner root:crontab" bash -c 'test "$(stat -c %U:%G /etc/cron.allow)" = root:crontab'

for file in .profile .bashrc .bash_logout; do
    check "$file mode 0600" bash -c \
        'test "$(stat -c %a "$1")" = 600' _ "$EXPECTED_REMOTE_HOME/$file"
done

for dir in /usr/local/sbin /usr/local/bin /usr/sbin /usr/bin /sbin /bin; do
    if [[ -d "$dir" ]]; then
        check "$dir owned by root" bash -c \
            'test "$(stat -Lc %U "$1")" = root' _ "$dir"

        check "$dir not group/world writable" bash -c \
            'mode=$(stat -Lc %a "$1") && (( (8#$mode & 0022) == 0 ))' _ "$dir"
    fi
done

echo
echo "7. PAM"

check "Faillock deny = 4" grep -Eq '^[[:space:]]*deny[[:space:]]*=[[:space:]]*4' /etc/security/faillock.conf
check "Faillock unlock = 900" grep -Eq '^[[:space:]]*unlock_time[[:space:]]*=[[:space:]]*900' /etc/security/faillock.conf
check "Password minimum length = 14" grep -Eq '^[[:space:]]*minlen[[:space:]]*=[[:space:]]*14' /etc/security/pwquality.conf
check "Password minimum classes = 4" grep -Eq '^[[:space:]]*minclass[[:space:]]*=[[:space:]]*4' /etc/security/pwquality.conf
check "Password maximum repeat = 3" grep -Eq '^[[:space:]]*maxrepeat[[:space:]]*=[[:space:]]*3' /etc/security/pwquality.conf

check "PAM nullok absent" bash -c \
    '! grep -q "pam_unix.so.*nullok" /etc/pam.d/common-auth'

check "Session umask 0027" bash -c \
    'grep -qE "pam_umask.so.*umask=0027" /etc/pam.d/common-session &&
     grep -qE "pam_umask.so.*umask=0027" /etc/pam.d/common-session-noninteractive'

echo
echo "8. GRUB"

check "GRUB superuser configured" grep -q '^set superusers="boot"' /boot/grub/grub.cfg
check "GRUB recovery disabled" grep -q '^GRUB_DISABLE_RECOVERY=true' /etc/default/grub
check "GRUB config mode 0600" bash -c 'test "$(stat -c %a /boot/grub/grub.cfg)" = 600'
check "GRUB custom script mode 0700" bash -c 'test "$(stat -c %a /etc/grub.d/01_users)" = 700'
check "GRUB configuration syntax" grub-script-check /boot/grub/grub.cfg

echo
echo "9. FILESYSTEM"

check "/tmp separate mount" mountpoint -q /tmp
check "/tmp ext4" bash -c 'test "$(findmnt -n -o FSTYPE /tmp)" = ext4'
check "/tmp nosuid" bash -c 'findmnt -n -o OPTIONS /tmp | grep -qw nosuid'
check "/tmp nodev" bash -c 'findmnt -n -o OPTIONS /tmp | grep -qw nodev'
check "/tmp noexec" bash -c 'findmnt -n -o OPTIONS /tmp | grep -qw noexec'
check "/tmp mode 1777" bash -c 'test "$(stat -c %a /tmp)" = 1777'

echo
echo "======================================"
echo " RESULTS"
echo "======================================"
printf 'PASS: %d\n' "$PASS"
printf 'FAIL: %d\n' "$FAIL"
printf 'TOTAL: %d\n' "$((PASS + FAIL))"

if (( FAIL > 0 )); then
    exit 1
fi
REMOTE
)

REMOTE_SCRIPT="${REMOTE_SCRIPT//__EXPECTED_SSH_SOURCE__/$SSH_SOURCE_IP}"
REMOTE_SCRIPT="${REMOTE_SCRIPT//__EXPECTED_REMOTE_HOME__/$REMOTE_HOME}"
REMOTE_B64=$(printf '%s' "$REMOTE_SCRIPT" | base64 -w0)

echo "======================================"
echo " PROJECT 2 SECURITY VERIFICATION"
echo " Target: $TARGET"
echo " SSH source: $SSH_SOURCE_IP"
echo " Remote home: $REMOTE_HOME"
echo "======================================"
echo
echo "You will be prompted for your Ubuntu sudo password once."

REMOTE_TMP="/tmp/project2-verify-${USER:-kali}-$$.sh"

echo "Transferring verification script to temporary remote file..."

if ! ssh -o ConnectTimeout=10 -i "$KEY" "$TARGET" \
    "umask 077; printf '%s' '$REMOTE_B64' | base64 -d > '$REMOTE_TMP' && chmod 600 '$REMOTE_TMP'"; then
    echo "ERROR: Could not transfer verification script."
    exit 1
fi

echo
echo "Starting verification. Enter your Ubuntu sudo password when prompted."

ssh -tt -o ConnectTimeout=10 -i "$KEY" "$TARGET" \
    "sudo bash '$REMOTE_TMP'; rc=\$?; rm -f '$REMOTE_TMP'; exit \$rc"

exit $?
