#!/bin/bash
# AI Security Agent — synthetic demo attack suite.
# Designed to run from Git Bash on Windows after Docker Compose is up.

set -u

BASE_URL="http://localhost:8000"
CONTAINER_LOG_DIR="/app/test_logs"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

declare -A LABELS=(
  ["01_ssh_bruteforce.log"]="SSH Brute-Force + Privilege Escalation"
  ["02_lateral_movement_exfil.log"]="Lateral Movement + Data Exfiltration"
  ["03_web_sqli_webshell.log"]="Web App — SQLi + Webshell Upload + RCE"
  ["04_ransomware.log"]="Ransomware — File Encryption + Recovery Inhibition"
  ["05_recon_portscan.log"]="Network Reconnaissance — Port Scan"
  ["06_windows_ad_attack.jsonl"]="Windows AD — Credential Access + Persistence"
)

declare -A SOURCE_TYPES=(
  ["01_ssh_bruteforce.log"]="syslog"
  ["02_lateral_movement_exfil.log"]="syslog"
  ["03_web_sqli_webshell.log"]="syslog"
  ["04_ransomware.log"]="syslog"
  ["05_recon_portscan.log"]="syslog"
  ["06_windows_ad_attack.jsonl"]="winevent_json"
)

FILES=(
  "01_ssh_bruteforce.log"
  "02_lateral_movement_exfil.log"
  "03_web_sqli_webshell.log"
  "04_ransomware.log"
  "05_recon_portscan.log"
  "06_windows_ad_attack.jsonl"
)

echo -e "\n${CYAN}AI Security Agent — Synthetic Demo Attack Suite${NC}\n"

# Health check — no Python dependency.
HEALTH_RESPONSE=$(curl -fsS "$BASE_URL/health" 2>/dev/null || true)
HEALTH=$(printf '%s' "$HEALTH_RESPONSE" |
  sed -n 's/.*"status"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')

if [ "$HEALTH" != "ok" ] && [ "$HEALTH" != "degraded" ]; then
  echo -e "${RED}[!] Agent health check failed (status=${HEALTH:-unreachable}).${NC}"
  echo "Response: $HEALTH_RESPONSE"
  exit 1
fi

echo -e "${GREEN}[✓] Agent reachable (status=$HEALTH).${NC}\n"

COUNT=0

for FILE in "${FILES[@]}"; do
  COUNT=$((COUNT + 1))

  LABEL="${LABELS[$FILE]}"
  SOURCE_TYPE="${SOURCE_TYPES[$FILE]}"
  CONTAINER_PATH="$CONTAINER_LOG_DIR/$FILE"

  echo -e "${CYAN}[$COUNT/${#FILES[@]}]${NC} ${YELLOW}$LABEL${NC}"

  RESPONSE=$(curl -fsS \
    -X POST "$BASE_URL/analyze" \
    -H "Content-Type: application/json" \
    -d "{\"source_type\":\"$SOURCE_TYPE\",\"file_path\":\"$CONTAINER_PATH\"}" \
    2>&1 || true)

  CASE_ID=$(printf '%s' "$RESPONSE" |
    sed -n 's/.*"case_id"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')

  if [ -z "$CASE_ID" ]; then
    echo -e "  ${RED}[✗] Failed: $RESPONSE${NC}"
  else
    echo -e "  ${GREEN}[✓] Accepted — case_id: $CASE_ID${NC}"
    echo -e "  Report: $BASE_URL/report/$CASE_ID"
  fi

  if [ "$COUNT" -lt "${#FILES[@]}" ]; then
    sleep 3
  fi
done

echo -e "\n${GREEN}All synthetic scenarios submitted.${NC}"
echo "Dashboard: http://localhost:8501"