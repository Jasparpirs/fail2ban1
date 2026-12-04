#!/bin/bash
# setup_sshd_kex_jail.sh
# Creates and tests the sshd-kex pre-auth filter, then enables and verifies
# a jail that uses it. Run with: sudo bash setup_sshd_kex_jail.sh

set -e

if [[ $EUID -ne 0 ]]; then
    echo "Please run this script with sudo: sudo bash setup_sshd_kex_jail.sh"
    exit 1
fi

echo "== Step 1: Creating the pre-auth filter =="
tee /etc/fail2ban/filter.d/sshd-kex.local > /dev/null <<'EOF'
[INCLUDES]
before = common.conf

[Definition]
_daemon = sshd(?:-session)?
failregex = ^%(__prefix_line)sConnection closed by <HOST> port \d+(?: \[preauth\])?\s*$
ignoreregex =
journalmatch = _SYSTEMD_UNIT=ssh.service + _COMM=sshd + _COMM=sshd-session
EOF
echo "Created /etc/fail2ban/filter.d/sshd-kex.local"

echo
echo "== Step 2: Testing the filter against a sample log =="
sample_file=$(mktemp)
trap 'rm -f -- "$sample_file"' EXIT
printf '%s\n' \
'Jan 12 10:00:01 debian sshd[1234]: error: kex_exchange_identification: Connection closed by remote host' \
'Jan 12 10:00:01 debian sshd[1234]: Connection closed by 192.0.2.55 port 41258 [preauth]' > "$sample_file"
fail2ban-regex -v "$sample_file" /etc/fail2ban/filter.d/sshd-kex.local

echo
echo "Expected: 'Lines: 2 lines, 0 ignored, 1 matched, 1 missed' with 192.0.2.55 captured as the host."
echo "If that line is not shown above, stop here and check the filter before continuing."
read -p "Press Enter to continue and create the jail, or Ctrl+C to stop..."

echo
echo "== Step 3: Creating the sshd-kex jail =="
tee /etc/fail2ban/jail.d/70-sshd-kex.local > /dev/null <<'EOF'
[sshd-kex]
enabled = true
filter = sshd-kex
port = ssh
backend = systemd
maxretry = 5
bantime = 1h
findtime = 10m
EOF
echo "Created /etc/fail2ban/jail.d/70-sshd-kex.local"
echo "Note: change 'port = ssh' above if your SSH server listens on a non-default port."

echo
echo "== Step 4: Validating configuration =="
fail2ban-client -t

echo
echo "== Step 5: Restarting fail2ban =="
systemctl restart fail2ban
sleep 2
fail2ban-client ping

echo
echo "== Step 6: Checking the sshd-kex jail status =="
fail2ban-client status sshd-kex

echo
echo "== Step 7: Testing the filter against the live journal =="
fail2ban-regex -v --journalmatch='_SYSTEMD_UNIT=ssh.service + _COMM=sshd + _COMM=sshd-session' 'systemd-journal[journalflags=1]' sshd-kex || true

echo
echo "Setup complete."
echo "Watch live bans:        sudo tail -f /var/log/fail2ban.log"
echo "Check jail status:      sudo fail2ban-client status sshd-kex"
echo "Unban an IP:            sudo fail2ban-client set sshd-kex unbanip <IP>"
echo "Disable this jail:      sudo rm /etc/fail2ban/jail.d/70-sshd-kex.local && sudo fail2ban-client -t && sudo systemctl reload fail2ban"
