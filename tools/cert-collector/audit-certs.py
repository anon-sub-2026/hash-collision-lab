#!/usr/bin/env python3
"""Full certificate audit for broken-by-design project.
Extracts X.509 certificates from PKCS7 containers and produces a complete analysis report.
"""

import subprocess
import json
import hashlib
import os
import sys
from pathlib import Path
from collections import Counter
from datetime import datetime

CERT_DIR = Path(__file__).parent / "certs"
OUTPUT_DIR = Path(__file__).parent.parent.parent / ".planning" / "deliverables"


def extract_cert_from_pkcs7(der_path: str):
    """Extract X.509 certificate info from a PKCS7 DER container."""
    try:
        # Step 1: Extract PEM certificate from PKCS7
        r1 = subprocess.run(
            ["openssl", "pkcs7", "-in", der_path, "-inform", "DER", "-print_certs"],
            capture_output=True, text=True, timeout=10
        )
        if r1.returncode != 0 or "BEGIN CERTIFICATE" not in r1.stdout:
            return None

        pem = r1.stdout

        # Step 2: Parse certificate details
        r2 = subprocess.run(
            ["openssl", "x509", "-noout",
             "-subject", "-issuer", "-dates", "-serial",
             "-fingerprint", "-sha256",
             "-text"],
            input=pem, capture_output=True, text=True, timeout=10
        )
        if r2.returncode != 0:
            return None

        text = r2.stdout

        # Step 3: Extract modulus for dedup
        r3 = subprocess.run(
            ["openssl", "x509", "-noout", "-modulus"],
            input=pem, capture_output=True, text=True, timeout=10
        )
        modulus = r3.stdout.strip() if r3.returncode == 0 else ""

        # Parse fields
        info = {"file": os.path.basename(der_path), "pem": pem}

        for line in text.split("\n"):
            line = line.strip()
            if line.startswith("subject="):
                info["subject"] = line[len("subject="):].strip()
            elif line.startswith("issuer="):
                info["issuer"] = line[len("issuer="):].strip()
            elif line.startswith("notBefore="):
                info["not_before"] = line[len("notBefore="):].strip()
            elif line.startswith("notAfter="):
                info["not_after"] = line[len("notAfter="):].strip()
            elif line.startswith("serial="):
                info["serial"] = line[len("serial="):].strip()
            elif line.startswith("sha256 Fingerprint=") or line.startswith("SHA256 Fingerprint="):
                info["sha256_fingerprint"] = line.split("=", 1)[1].strip()
            elif "Signature Algorithm:" in line and "signature_algorithm" not in info:
                info["signature_algorithm"] = line.split(":", 1)[1].strip()
            elif "Public-Key:" in line:
                # Extract key size like "(2048 bit)"
                import re
                m = re.search(r"\((\d+) bit\)", line)
                if m:
                    info["key_bits"] = int(m.group(1))
            elif "Public Key Algorithm:" in line:
                info["key_algorithm"] = line.split(":", 1)[1].strip()

        info["modulus_hash"] = hashlib.sha256(modulus.encode()).hexdigest()[:16] if modulus else "unknown"

        return info

    except subprocess.TimeoutExpired:
        return None
    except Exception as e:
        return None


def main():
    if not CERT_DIR.exists():
        print(f"ERROR: {CERT_DIR} not found", file=sys.stderr)
        sys.exit(1)

    der_files = sorted(CERT_DIR.glob("*.der"))
    print(f"Scanning {len(der_files)} .der files in {CERT_DIR}...")

    certs = []
    failed = []

    for i, f in enumerate(der_files):
        info = extract_cert_from_pkcs7(str(f))
        if info:
            certs.append(info)
        else:
            failed.append(f.name)
        if (i + 1) % 50 == 0:
            print(f"  Processed {i+1}/{len(der_files)}...")

    print(f"\nResults: {len(certs)} parsed, {len(failed)} failed")

    # === Analysis ===
    # Unique certs by modulus hash
    modulus_map = {}
    for c in certs:
        mh = c["modulus_hash"]
        if mh not in modulus_map:
            modulus_map[mh] = c

    unique_certs = list(modulus_map.values())

    # Distributions (all certs)
    all_sig_alg = Counter(c.get("signature_algorithm", "unknown") for c in certs)
    all_key_bits = Counter(c.get("key_bits", 0) for c in certs)

    # Distributions (unique certs)
    uniq_sig_alg = Counter(c.get("signature_algorithm", "unknown") for c in unique_certs)
    uniq_key_bits = Counter(c.get("key_bits", 0) for c in unique_certs)

    # === Generate Report ===
    now = datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")
    report = []
    report.append(f"# Certificate Audit Report")
    report.append(f"")
    report.append(f"> Generated: {now}")
    report.append(f"> Source: {CERT_DIR}")
    report.append(f"> Tool: audit-certs.py (openssl pkcs7 + x509)")
    report.append(f"")
    report.append(f"## Summary")
    report.append(f"")
    report.append(f"| Metric | Count |")
    report.append(f"|--------|-------|")
    report.append(f"| Total .der files | {len(der_files)} |")
    report.append(f"| Successfully parsed | {len(certs)} |")
    report.append(f"| Failed to parse | {len(failed)} |")
    report.append(f"| **Unique certificates (by modulus)** | **{len(unique_certs)}** |")
    report.append(f"")

    # Signature Algorithm Distribution (ALL certs)
    report.append(f"## Signature Algorithm Distribution (All {len(certs)} certs)")
    report.append(f"")
    report.append(f"| Algorithm | Count | Percentage |")
    report.append(f"|-----------|-------|------------|")
    for alg, cnt in all_sig_alg.most_common():
        pct = cnt / len(certs) * 100
        report.append(f"| {alg} | {cnt} | {pct:.1f}% |")
    report.append(f"")

    # Signature Algorithm Distribution (UNIQUE certs)
    report.append(f"## Signature Algorithm Distribution (Unique {len(unique_certs)} certs)")
    report.append(f"")
    report.append(f"| Algorithm | Count | Percentage |")
    report.append(f"|-----------|-------|------------|")
    for alg, cnt in uniq_sig_alg.most_common():
        pct = cnt / len(unique_certs) * 100
        report.append(f"| {alg} | {cnt} | {pct:.1f}% |")
    report.append(f"")

    # Key Size Distribution (ALL)
    report.append(f"## Key Size Distribution (All {len(certs)} certs)")
    report.append(f"")
    report.append(f"| Key Size | Count | Percentage |")
    report.append(f"|----------|-------|------------|")
    for bits, cnt in all_key_bits.most_common():
        pct = cnt / len(certs) * 100
        report.append(f"| RSA-{bits} | {cnt} | {pct:.1f}% |")
    report.append(f"")

    # Key Size Distribution (UNIQUE)
    report.append(f"## Key Size Distribution (Unique {len(unique_certs)} certs)")
    report.append(f"")
    report.append(f"| Key Size | Count | Percentage |")
    report.append(f"|----------|-------|------------|")
    for bits, cnt in uniq_key_bits.most_common():
        pct = cnt / len(unique_certs) * 100
        report.append(f"| RSA-{bits} | {cnt} | {pct:.1f}% |")
    report.append(f"")

    # Paper comparison
    report.append(f"## Paper vs Actual Data Comparison")
    report.append(f"")
    report.append(f"| Metric | Paper Claims | Actual (All) | Actual (Unique) |")
    report.append(f"|--------|-------------|--------------|-----------------|")
    report.append(f"| Total APKs/files | 500 | {len(certs)} | — |")
    report.append(f"| Distinct certs | 123 | — | {len(unique_certs)} |")

    def get_pct(counter, total, *keys):
        s = sum(counter.get(k, 0) for k in keys)
        return f"{s} ({s/total*100:.1f}%)" if total > 0 else "0"

    md5_keys = [k for k in all_sig_alg if "md5" in k.lower()]
    sha1_keys = [k for k in all_sig_alg if "sha1" in k.lower()]
    sha256_keys = [k for k in all_sig_alg if "sha256" in k.lower() or "sha384" in k.lower() or "sha512" in k.lower()]

    report.append(f"| MD5 signing | 12 (9.8%) | {get_pct(all_sig_alg, len(certs), *md5_keys)} | {get_pct(uniq_sig_alg, len(unique_certs), *md5_keys)} |")
    report.append(f"| SHA-1 signing | 27 (22.0%) | {get_pct(all_sig_alg, len(certs), *sha1_keys)} | {get_pct(uniq_sig_alg, len(unique_certs), *sha1_keys)} |")
    report.append(f"| SHA-256+ signing | 84 (68.3%) | {get_pct(all_sig_alg, len(certs), *sha256_keys)} | {get_pct(uniq_sig_alg, len(unique_certs), *sha256_keys)} |")
    report.append(f"| RSA-1024 | 38 (30.9%) | {get_pct(all_key_bits, len(certs), 1024)} | {get_pct(uniq_key_bits, len(unique_certs), 1024)} |")
    report.append(f"| RSA-2048 | 79 (64.2%) | {get_pct(all_key_bits, len(certs), 2048)} | {get_pct(uniq_key_bits, len(unique_certs), 2048)} |")
    report.append(f"| RSA-4096/EC | 6 (4.9%) | {get_pct(all_key_bits, len(certs), 4096)} | {get_pct(uniq_key_bits, len(unique_certs), 4096)} |")
    report.append(f"")

    # Unique cert details
    report.append(f"## Unique Certificate Details ({len(unique_certs)} certs)")
    report.append(f"")
    report.append(f"| # | Subject (CN) | Key | Sig Alg | Not Before | Not After | Modulus Hash |")
    report.append(f"|---|-------------|-----|---------|------------|-----------|-------------|")
    for i, c in enumerate(sorted(unique_certs, key=lambda x: x.get("key_bits", 0)), 1):
        subj = c.get("subject", "?")
        # Extract CN from subject
        cn = subj
        if "CN=" in subj or "CN =" in subj:
            cn = subj.split("CN")[-1].split("=")[-1].split(",")[0].strip()
        cn = cn[:30]
        key = f"RSA-{c.get('key_bits', '?')}"
        sig = c.get("signature_algorithm", "?")
        nb = c.get("not_before", "?")[:11]
        na = c.get("not_after", "?")[:11]
        mh = c.get("modulus_hash", "?")
        report.append(f"| {i} | {cn} | {key} | {sig} | {nb} | {na} | {mh} |")
    report.append(f"")

    if failed:
        report.append(f"## Failed Files ({len(failed)})")
        report.append(f"")
        for f in failed:
            report.append(f"- {f}")
        report.append(f"")

    # Verification hash
    report.append(f"## Verification")
    report.append(f"")
    report.append(f"```bash")
    report.append(f"# Reproduce this audit:")
    report.append(f"cd tools/cert-collector && python3 audit-certs.py")
    report.append(f"# Verify cert count:")
    report.append(f"ls certs/*.der | wc -l  # Expected: {len(der_files)}")
    report.append(f"```")

    # Write report
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    report_path = OUTPUT_DIR / "cert-audit-20260329.md"
    with open(report_path, "w") as f:
        f.write("\n".join(report))
    print(f"\nReport written to: {report_path}")

    # Also write JSON for machine consumption
    json_path = OUTPUT_DIR / "cert-audit-20260329.json"
    json_data = {
        "generated": now,
        "total_files": len(der_files),
        "parsed": len(certs),
        "failed": len(failed),
        "unique_by_modulus": len(unique_certs),
        "sig_algorithm_all": dict(all_sig_alg),
        "sig_algorithm_unique": dict(uniq_sig_alg),
        "key_bits_all": {str(k): v for k, v in all_key_bits.items()},
        "key_bits_unique": {str(k): v for k, v in uniq_key_bits.items()},
        "unique_certs": [{k: v for k, v in c.items() if k != "pem"} for c in unique_certs],
    }
    with open(json_path, "w") as f:
        json.dump(json_data, f, indent=2, ensure_ascii=False)
    print(f"JSON written to: {json_path}")


if __name__ == "__main__":
    main()
