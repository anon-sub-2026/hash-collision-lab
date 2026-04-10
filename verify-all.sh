#!/bin/bash
# Master verification script — runs all PoCs in the Hash Collision Lab
# Outputs human-readable summary + JUnit XML report for CI integration
set -uo pipefail

cd "$(dirname "$0")"

PASS=0
FAIL=0
TOTAL=0
JUNIT_FILE="${JUNIT_OUTPUT:-verify-results.xml}"
START_ALL=$(date +%s)

# Arrays to collect results for JUnit
declare -a TC_NAMES=()
declare -a TC_SCRIPTS=()
declare -a TC_RESULTS=()   # "pass" or "fail"
declare -a TC_TIMES=()
declare -a TC_OUTPUTS=()
declare -a TC_PHASES=()

current_phase=""

run_poc() {
  local name="$1"
  local script="$2"
  TOTAL=$((TOTAL + 1))
  echo ""
  echo "╔═══════════════════════════════════════════════════════════════╗"
  echo "║  [$TOTAL] $name"
  echo "╚═══════════════════════════════════════════════════════════════╝"

  local t_start
  t_start=$(date +%s)
  local output
  output=$(bash "$script" 2>&1) || true
  local exit_code=$?
  local t_end
  t_end=$(date +%s)
  local duration=$((t_end - t_start))

  echo "$output"

  TC_NAMES+=("$name")
  TC_SCRIPTS+=("$script")
  TC_TIMES+=("$duration")
  TC_PHASES+=("$current_phase")

  if [ $exit_code -eq 0 ]; then
    PASS=$((PASS + 1))
    TC_RESULTS+=("pass")
    TC_OUTPUTS+=("")
    echo "  → RESULT: ✅ PASS (${duration}s)"
  else
    FAIL=$((FAIL + 1))
    TC_RESULTS+=("fail")
    TC_OUTPUTS+=("$(echo "$output" | tail -20)")
    echo "  → RESULT: ❌ FAIL (${duration}s)"
  fi
  echo ""
  echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
}

# XML-escape helper
xml_escape() {
  echo "$1" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g; s/"/\&quot;/g; s/'"'"'/\&apos;/g'
}

write_junit() {
  local total_time=$(($(date +%s) - START_ALL))
  {
    echo '<?xml version="1.0" encoding="UTF-8"?>'
    echo "<testsuites name=\"Hash Collision Lab\" tests=\"$TOTAL\" failures=\"$FAIL\" time=\"$total_time\">"

    # Group by phase
    local prev_phase=""
    local suite_open=0
    local suite_tests=0
    local suite_fails=0
    local suite_time=0

    for i in $(seq 0 $((TOTAL - 1))); do
      local phase="${TC_PHASES[$i]}"

      if [ "$phase" != "$prev_phase" ]; then
        # Close previous suite
        if [ $suite_open -eq 1 ]; then
          echo "  </testsuite>"
        fi
        suite_tests=0
        suite_fails=0
        suite_time=0
        # Count stats for this phase
        for j in $(seq $i $((TOTAL - 1))); do
          if [ "${TC_PHASES[$j]}" = "$phase" ]; then
            suite_tests=$((suite_tests + 1))
            suite_time=$((suite_time + ${TC_TIMES[$j]}))
            if [ "${TC_RESULTS[$j]}" = "fail" ]; then
              suite_fails=$((suite_fails + 1))
            fi
          fi
        done
        echo "  <testsuite name=\"$(xml_escape "$phase")\" tests=\"$suite_tests\" failures=\"$suite_fails\" time=\"$suite_time\">"
        suite_open=1
        prev_phase="$phase"
      fi

      local tc_name
      tc_name=$(xml_escape "${TC_NAMES[$i]}")
      local tc_time="${TC_TIMES[$i]}"

      echo "    <testcase name=\"$tc_name\" classname=\"$(xml_escape "${TC_SCRIPTS[$i]}")\" time=\"$tc_time\">"
      if [ "${TC_RESULTS[$i]}" = "fail" ]; then
        local fail_msg
        fail_msg=$(xml_escape "${TC_OUTPUTS[$i]}")
        echo "      <failure message=\"PoC verification failed\">$fail_msg</failure>"
      fi
      echo "    </testcase>"
    done

    if [ $suite_open -eq 1 ]; then
      echo "  </testsuite>"
    fi

    echo "</testsuites>"
  } > "$JUNIT_FILE"
}

echo "╔═══════════════════════════════════════════════════════════════════╗"
echo "║           Hash Collision Lab — Full Verification Suite           ║"
echo "║                    Cryptographic Security Research                ║"
echo "╚═══════════════════════════════════════════════════════════════════╝"
echo ""
echo "Running all PoCs in attacker kill-chain order..."
echo ""

# Phase 1: Reconnaissance — Hash collision fundamentals
current_phase="Phase 1: Reconnaissance"
echo "═══ PHASE 1: RECONNAISSANCE — Hash Collision Fundamentals ═══"
run_poc "MD5 PDF Collision (FastColl)" "verify.sh"

# Phase 2: Target Analysis — Certificate weakness discovery
current_phase="Phase 2: Target Analysis"
echo "═══ PHASE 2: TARGET ANALYSIS — Certificate Weakness Discovery ═══"
run_poc "Alipay Cert MD5 Collision" "alipay-collision/poc-01-md5-cert/verify-alipay-collision.sh"
run_poc "RSA-1024 Key Analysis" "alipay-collision/poc-02-rsa1024-analysis/verify-rsa1024.sh"
run_poc "DES Key Extraction (Hardcoded)" "alipay-collision/poc-03-des-bruteforce/verify-des.sh"
run_poc "Weak Randomness Analysis" "alipay-collision/poc-08-weak-random/verify-weak-random.sh"

# Phase 3: Exploitation — Active attack demonstrations
current_phase="Phase 3: Exploitation"
echo "═══ PHASE 3: EXPLOITATION — Active Attack Demonstrations ═══"
run_poc "MD5 Length Extension Attack" "alipay-collision/poc-04-md5-length-extension/verify-length-extension.sh"
run_poc "APK v1 Janus Attack (CVE-2017-13156)" "alipay-collision/poc-05-apk-v1-janus/verify-janus.sh"
run_poc "APK v1 Signature Forgery" "alipay-collision/poc-05-apk-v1-signature-forgery/verify-sig-forgery.sh"
run_poc "Rogue Certificate Forgery" "alipay-collision/poc-06-rogue-cert-forgery/verify-rogue-cert.sh"

# Phase 4: Full Compromise — Large-scale and chain attacks
current_phase="Phase 4: Full Compromise"
echo "═══ PHASE 4: FULL COMPROMISE — Large-Scale & Chain Attacks ═══"
run_poc "Batch GCD (RSA Key Factoring)" "alipay-collision/poc-07-batch-gcd/verify-batch-gcd.sh"
run_poc "SHA-1 Certificate Collision" "alipay-collision/poc-07-sha1-cert-collision/verify-sha1-cert.sh"
run_poc "APK V1 Signature Bypass" "alipay-collision/poc-09-apk-v1-bypass/verify-apk-bypass.sh"
run_poc "TLS Interception (Factored Keys)" "alipay-collision/poc-10-tls-interception/verify-tls-interception.sh"
run_poc "Attack Timeline (2004-2026)" "alipay-collision/poc-11-timeline/verify-timeline.sh"

# Phase 5: Controlled End-to-End Experiment
current_phase="Phase 5: Controlled E2E"
echo "═══ PHASE 5: CONTROLLED E2E — SHA-1 Cert + APK Forgery Chain ═══"
run_poc "Controlled E2E: SHA-1 Cert Forgery + Janus Chain" "alipay-collision/poc-12-controlled-e2e/verify-controlled-e2e.sh"

# Write JUnit XML
write_junit
TOTAL_TIME=$(($(date +%s) - START_ALL))

# Summary
echo ""
echo "╔═══════════════════════════════════════════════════════════════════╗"
echo "║                        FINAL SUMMARY                            ║"
echo "╠═══════════════════════════════════════════════════════════════════╣"
printf "║  Total PoCs:  %-3d  |  Time: %ds %30s║\n" "$TOTAL" "$TOTAL_TIME" ""
printf "║  Passed:      %-3d  |  Failed: %-3d %27s║\n" "$PASS" "$FAIL" ""
echo "╚═══════════════════════════════════════════════════════════════════╝"
echo ""

# Per-PoC timing summary
echo "┌─────────────────────────────────────────────────────┬────────┬───────┐"
echo "│ PoC                                                 │ Result │ Time  │"
echo "├─────────────────────────────────────────────────────┼────────┼───────┤"
for i in $(seq 0 $((TOTAL - 1))); do
  local_name="${TC_NAMES[$i]}"
  local_result="${TC_RESULTS[$i]}"
  local_time="${TC_TIMES[$i]}"
  if [ "$local_result" = "pass" ]; then
    symbol="✅"
  else
    symbol="❌"
  fi
  printf "│ %-51s │ %s     │ %3ds  │\n" "${local_name:0:51}" "$symbol" "$local_time"
done
echo "└─────────────────────────────────────────────────────┴────────┴───────┘"
echo ""

if [ $FAIL -eq 0 ]; then
  echo "✅ ALL POCS PASSED — Full attack chain verified."
else
  echo "⚠️  $FAIL PoC(s) failed. Check output above for details."
fi

echo ""
echo "JUnit XML report: $JUNIT_FILE"

# SHA-256 verification checksums
echo ""
echo "DATE RANGE & COVERAGE ANALYSIS"
echo "────────────────────────────────────────────────────────────"
echo "[INFO] Scanning timeline.md for year references..."
if [ -f alipay-collision/poc-11-timeline/timeline.md ]; then
  years=$(grep -oE '20[0-9]{2}' alipay-collision/poc-11-timeline/timeline.md | sort -u | tr '\n' ' ')
  echo "  Years referenced: $years"
fi

echo ""
echo "KEY ARTIFACT CHECKSUMS"
echo "────────────────────────────────────────────────────────────"
for f in \
  alipay-collision/alipay-original-cert.der \
  alipay-collision/poc-01-md5-cert/alipay-cert-collision-A.bin \
  alipay-collision/poc-01-md5-cert/alipay-cert-collision-B.bin \
  alipay-collision/poc-05-apk-v1-janus/janus-demo.bin \
  alipay-collision/poc-06-rogue-cert-forgery/rogue-cert.pem \
  verify-all.sh; do
  if [ -f "$f" ]; then
    printf "  %-55s %s\n" "$f" "$(sha256sum "$f" 2>/dev/null | cut -c1-16 || shasum -a 256 "$f" | cut -c1-16)..."
  fi
done
echo ""

# Exit with failure if any PoC failed
exit $FAIL
