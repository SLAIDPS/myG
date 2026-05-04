#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SYSLOG_STAMP="$(date '+%b %d %H:%M:%S')"
APACHE_STAMP="$(date '+%d/%b/%Y:%H:%M:%S %z')"
AUDIT_EPOCH="$(date '+%s')"

cat >> "$ROOT_DIR/demo-logs/auth.log" <<EOF
$SYSLOG_STAMP lab-host sudo: pam_unix(sudo:session): session opened for user analyst by analyst(uid=1001)
$SYSLOG_STAMP lab-host sshd[2201]: Failed password for invalid user root from 198.51.100.8 port 22 ssh2
EOF

cat >> "$ROOT_DIR/demo-logs/syslog" <<EOF
$SYSLOG_STAMP lab-host systemd[1]: Started Session cleanup of temporary directories.
$SYSLOG_STAMP lab-host kernel: interface eth0 link is up at 1000 Mbps full duplex
$SYSLOG_STAMP lab-host kernel: possible overload detected, out of memory while processing worker queue
EOF

cat >> "$ROOT_DIR/demo-logs/audit.log" <<EOF
type=USER_CMD msg=audit(${AUDIT_EPOCH}.101:210): pid=2202 uid=1000 auid=1000 cmd=journalctl -u ssh.service -n 20
type=SERVICE_START msg=audit(${AUDIT_EPOCH}.102:211): unit=cron.service result=success hostname=lab-host
type=EXECVE msg=audit(1711755802.101:190): argc=3 a0="/bin/bash" a1="-c" a2="chmod 777 /tmp/x && /tmp/x"
EOF

cat >> "$ROOT_DIR/demo-logs/web.log" <<EOF
198.51.100.10 - - [${APACHE_STAMP}] "GET /health HTTP/1.1" 200 96 "-" "curl/8.0"
198.51.100.10 - - [${APACHE_STAMP}] "GET /dashboard HTTP/1.1" 200 2410 "-" "Mozilla/5.0"
203.0.113.10 - - [${APACHE_STAMP}] "GET /search?q=<script>alert(1)</script> HTTP/1.1" 200 220 "-" "curl/8.0"
EOF

echo "Appended balanced demo events to demo-logs/"
