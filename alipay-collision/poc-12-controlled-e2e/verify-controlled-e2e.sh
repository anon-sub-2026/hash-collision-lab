#!/bin/bash
echo "╔═══════════════════════════════════════════════════════════════╗"
echo "║  Controlled E2E: SHA-1 Cert Forgery + APK v1 Signature      ║"
echo "╚═══════════════════════════════════════════════════════════════╝"
echo ""

DIR="$(cd "$(dirname "$0")" && pwd)"

# Check prerequisites
for tool in keytool jarsigner openssl python3; do
  if ! command -v "$tool" &>/dev/null; then
    echo "ERROR: $tool not found"
    exit 1
  fi
done

python3 "$DIR/controlled-e2e-experiment.py"
