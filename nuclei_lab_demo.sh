#!/bin/bash
# ============================================================================
#  NUCLEI LAB DEMONSTRATION SCRIPT - Mansour Sharha
#  Offensive Security Tool - Web Application Vulnerability Assessment
#  For Lab & Educational Purposes Only
# ============================================================================
#
#  TOOL:   Nuclei v3.7.1 by ProjectDiscovery
#  GITHUB: https://github.com/projectdiscovery/nuclei
#  LICENSE: GPL-2.0
#
#  PREREQUISITES:
#    - Ubuntu 22.04+ / Kali Linux (recommended)
#    - Go 1.21+ installed (for go install method)
#    - A controlled lab target (DVWA, OWASP Juice Shop, or similar)
#
#  WARNING: Only use against systems you own or have explicit permission
#           to test. Unauthorized scanning is illegal.
# ============================================================================

set -euo pipefail

# --- Configuration ---
TARGET_URL="${1:-http://localhost:8080}"    # Default: local lab target
OUTPUT_DIR="./nuclei_results_$(date +%Y%m%d_%H%M%S)"
SEVERITY="critical,high,medium"
RATE_LIMIT=150

# Colors for terminal output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

print_banner() {
    echo -e "${CYAN}"
    echo "  =================================================================="
    echo "   _   _ _   _  ____ _     _____ ___   _        _    ____  "
    echo "  | \ | | | | |/ ___| |   | ____|_ _| | |      / \  | __ )"
    echo "  |  \| | | | | |   | |   |  _|  | |  | |     / _ \ |  _ \\"
    echo "  | |\  | |_| | |___| |___| |___ | |  | |___ / ___ \| |_) |"
    echo "  |_| \_|\___/ \____|_____|_____|___| |_____/_/   \_\____/"
    echo ""
    echo "   Web Application Vulnerability Assessment Lab"
    echo "   Powered by Nuclei v3.7.1 - ProjectDiscovery"
    echo "  =================================================================="
    echo -e "${NC}"
}

# ============================================================================
# STEP 1: INSTALLATION CHECK
# ============================================================================
check_installation() {
    echo -e "${YELLOW}[STEP 1] Checking Nuclei Installation...${NC}"

    if command -v nuclei &> /dev/null; then
        NUCLEI_VERSION=$(nuclei -version 2>&1 | head -1)
        echo -e "${GREEN}[+] Nuclei is installed: ${NUCLEI_VERSION}${NC}"
    else
        echo -e "${RED}[-] Nuclei not found. Installing...${NC}"

        # Method 1: Go Install (recommended)
        if command -v go &> /dev/null; then
            echo -e "${CYAN}[*] Installing via Go...${NC}"
            go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
        # Method 2: Direct binary download
        else
            echo -e "${CYAN}[*] Downloading pre-built binary...${NC}"
            LATEST=$(curl -s https://api.github.com/repos/projectdiscovery/nuclei/releases/latest | grep tag_name | cut -d '"' -f 4)
            wget -q "https://github.com/projectdiscovery/nuclei/releases/download/${LATEST}/nuclei_${LATEST#v}_linux_amd64.zip"
            unzip -o "nuclei_${LATEST#v}_linux_amd64.zip" -d /usr/local/bin/
            rm -f "nuclei_${LATEST#v}_linux_amd64.zip"
        fi

        echo -e "${GREEN}[+] Installation complete.${NC}"
    fi

    # Update templates to latest
    echo -e "${CYAN}[*] Updating Nuclei templates...${NC}"
    nuclei -update-templates 2>&1 | tail -3
    echo ""
}

# ============================================================================
# STEP 2: BASIC RECONNAISSANCE SCAN
# ============================================================================
run_recon_scan() {
    echo -e "${YELLOW}[STEP 2] Running Reconnaissance Scan...${NC}"
    echo -e "${CYAN}[*] Target: ${TARGET_URL}${NC}"
    echo -e "${CYAN}[*] Checking for technologies, exposed panels, and info leaks${NC}"
    echo ""

    mkdir -p "$OUTPUT_DIR"

    # Scan for technologies and exposed information
    nuclei -u "$TARGET_URL" \
        -t http/technologies/ \
        -t http/exposed-panels/ \
        -t http/miscellaneous/ \
        -silent \
        -rate-limit "$RATE_LIMIT" \
        -o "$OUTPUT_DIR/recon_results.txt" \
        2>/dev/null || true

    RECON_COUNT=$(wc -l < "$OUTPUT_DIR/recon_results.txt" 2>/dev/null || echo "0")
    echo -e "${GREEN}[+] Reconnaissance complete: ${RECON_COUNT} findings${NC}"
    echo ""
}

# ============================================================================
# STEP 3: VULNERABILITY SCAN
# ============================================================================
run_vuln_scan() {
    echo -e "${YELLOW}[STEP 3] Running Vulnerability Scan...${NC}"
    echo -e "${CYAN}[*] Scanning for CVEs, misconfigurations, and exposures${NC}"
    echo -e "${CYAN}[*] Severity filter: ${SEVERITY}${NC}"
    echo ""

    # Full vulnerability assessment
    nuclei -u "$TARGET_URL" \
        -t http/cves/ \
        -t http/vulnerabilities/ \
        -t http/misconfiguration/ \
        -t http/exposures/ \
        -t http/default-logins/ \
        -severity "$SEVERITY" \
        -rate-limit "$RATE_LIMIT" \
        -jsonl \
        -o "$OUTPUT_DIR/vuln_results.jsonl" \
        2>/dev/null || true

    # Also save human-readable output
    nuclei -u "$TARGET_URL" \
        -t http/cves/ \
        -t http/vulnerabilities/ \
        -t http/misconfiguration/ \
        -severity "$SEVERITY" \
        -rate-limit "$RATE_LIMIT" \
        -o "$OUTPUT_DIR/vuln_results.txt" \
        2>/dev/null || true

    VULN_COUNT=$(wc -l < "$OUTPUT_DIR/vuln_results.txt" 2>/dev/null || echo "0")
    echo -e "${GREEN}[+] Vulnerability scan complete: ${VULN_COUNT} findings${NC}"
    echo ""
}

# ============================================================================
# STEP 4: CUSTOM TEMPLATE SCAN
# ============================================================================
run_custom_template() {
    echo -e "${YELLOW}[STEP 4] Running Custom Template Scan...${NC}"
    echo -e "${CYAN}[*] Creating and running a custom admin panel detection template${NC}"
    echo ""

    # Create a custom Nuclei template
    cat > "$OUTPUT_DIR/custom-admin-detect.yaml" << 'TEMPLATE'
id: custom-admin-panel-detect

info:
  name: Custom Admin Panel Detection
  author: security-analyst
  severity: medium
  description: Detects common admin panel login pages
  tags: exposure,panel,admin

http:
  - method: GET
    path:
      - "{{BaseURL}}/admin"
      - "{{BaseURL}}/admin/login"
      - "{{BaseURL}}/administrator"
      - "{{BaseURL}}/wp-admin"
      - "{{BaseURL}}/cpanel"
      - "{{BaseURL}}/manager"
      - "{{BaseURL}}/dashboard"
      - "{{BaseURL}}/console"

    matchers-condition: and
    matchers:
      - type: status
        status:
          - 200
          - 301
          - 302

      - type: word
        words:
          - "admin"
          - "login"
          - "password"
          - "sign in"
          - "dashboard"
        condition: or
        part: body

    extractors:
      - type: regex
        part: header
        name: server
        regex:
          - "Server: (.*)"
TEMPLATE

    echo -e "${GREEN}[+] Custom template created: custom-admin-detect.yaml${NC}"
    echo ""

    # Display the template content
    echo -e "${CYAN}--- Template Content ---${NC}"
    cat "$OUTPUT_DIR/custom-admin-detect.yaml"
    echo -e "${CYAN}--- End Template ---${NC}"
    echo ""

    # Run the custom template
    nuclei -u "$TARGET_URL" \
        -t "$OUTPUT_DIR/custom-admin-detect.yaml" \
        -rate-limit "$RATE_LIMIT" \
        -o "$OUTPUT_DIR/custom_results.txt" \
        2>/dev/null || true

    CUSTOM_COUNT=$(wc -l < "$OUTPUT_DIR/custom_results.txt" 2>/dev/null || echo "0")
    echo -e "${GREEN}[+] Custom template scan complete: ${CUSTOM_COUNT} findings${NC}"
    echo ""
}

# ============================================================================
# STEP 5: GENERATE SUMMARY REPORT
# ============================================================================
generate_report() {
    echo -e "${YELLOW}[STEP 5] Generating Summary Report...${NC}"
    echo ""

    REPORT_FILE="$OUTPUT_DIR/assessment_report.txt"

    cat > "$REPORT_FILE" << EOF
================================================================================
         NUCLEI WEB APPLICATION VULNERABILITY ASSESSMENT REPORT
================================================================================

Date:       $(date '+%Y-%m-%d %H:%M:%S')
Target:     ${TARGET_URL}
Scanner:    Nuclei v3.7.1 (ProjectDiscovery)
Severity:   ${SEVERITY}

================================================================================
RECONNAISSANCE FINDINGS
================================================================================
$(cat "$OUTPUT_DIR/recon_results.txt" 2>/dev/null || echo "No findings")

================================================================================
VULNERABILITY FINDINGS
================================================================================
$(cat "$OUTPUT_DIR/vuln_results.txt" 2>/dev/null || echo "No findings")

================================================================================
CUSTOM TEMPLATE FINDINGS (Admin Panel Detection)
================================================================================
$(cat "$OUTPUT_DIR/custom_results.txt" 2>/dev/null || echo "No findings")

================================================================================
RECOMMENDATIONS
================================================================================
1. Patch all critical and high-severity CVEs immediately
2. Remove or restrict access to exposed admin panels
3. Fix misconfigurations (missing security headers, directory listing)
4. Implement rate limiting and WAF rules
5. Conduct regular automated scanning with Nuclei in CI/CD pipelines

================================================================================
DISCLAIMER: This assessment was performed in a controlled lab environment
for educational purposes only. Always obtain proper authorization before
testing any system.
================================================================================
EOF

    echo -e "${GREEN}[+] Report saved to: ${REPORT_FILE}${NC}"
    echo ""

    # Print summary statistics
    echo -e "${CYAN}============================================${NC}"
    echo -e "${CYAN}  ASSESSMENT SUMMARY${NC}"
    echo -e "${CYAN}============================================${NC}"
    TOTAL_RECON=$(wc -l < "$OUTPUT_DIR/recon_results.txt" 2>/dev/null || echo "0")
    TOTAL_VULN=$(wc -l < "$OUTPUT_DIR/vuln_results.txt" 2>/dev/null || echo "0")
    TOTAL_CUSTOM=$(wc -l < "$OUTPUT_DIR/custom_results.txt" 2>/dev/null || echo "0")
    echo -e "  Recon findings:    ${TOTAL_RECON}"
    echo -e "  Vuln findings:     ${TOTAL_VULN}"
    echo -e "  Custom findings:   ${TOTAL_CUSTOM}"
    echo -e "  Total findings:    $((TOTAL_RECON + TOTAL_VULN + TOTAL_CUSTOM))"
    echo -e "${CYAN}============================================${NC}"
    echo ""
    echo -e "${GREEN}[+] All results saved to: ${OUTPUT_DIR}/${NC}"
}

# ============================================================================
# MAIN EXECUTION
# ============================================================================
main() {
    print_banner

    echo -e "${RED}============================================${NC}"
    echo -e "${RED}  EDUCATIONAL USE ONLY - LAB ENVIRONMENT${NC}"
    echo -e "${RED}  Do NOT scan unauthorized targets!${NC}"
    echo -e "${RED}============================================${NC}"
    echo ""

    check_installation
    run_recon_scan
    run_vuln_scan
    run_custom_template
    generate_report

    echo -e "${GREEN}[COMPLETE] Assessment finished successfully.${NC}"
}

# Run with target URL as argument, or defaults to localhost:8080
# Usage: ./nuclei_lab_demo.sh http://your-lab-target.local
main
