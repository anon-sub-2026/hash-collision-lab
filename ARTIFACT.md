# Artifact Appendix: Longitudinal Analysis of Cryptographic Decay in Mobile Payment Infrastructure

**Paper:** ACM CCS 2026 Submission
**Badges sought:** Available, Functional, Reproduced

---

## TL;DR

```bash
# Option 1: Docker (recommended, ~45 min)
docker pull anon-sub-2026/hash-collision-lab:ccs2026
docker run --rm anon-sub-2026/hash-collision-lab:ccs2026

# Option 2: Local (requires Python 3.10+, OpenSSL 3.x)
git clone https://github.com/anon-sub-2026/hash-collision-lab
cd hash-collision-lab && bash verify-all.sh
```

All 15 findings (F1--F15) are verified with SHA-256 checksums. Expected: 15/15 PASS.

---

## Abstract

This artifact accompanies our paper analyzing cryptographic weaknesses in
mobile payment APK signing infrastructure. It contains:

1. **15 proof-of-concept scripts** reproducing findings F1--F15
2. **CertAudit v1.0** toolkit for APK certificate analysis
3. **Certificate dataset** (220 APKs, 73 unique certificates by modulus)
4. **Pre-computed artifacts** (collision pairs, factored keys, forged certificates)
5. **Master verification suite** (`verify-all.sh`) with JUnit XML output

The artifact enables independent verification of every claim in the paper.

---

## Scope

### Badges Sought

| Badge | Justification |
|-------|---------------|
| **Available** | Code, data, and Docker image hosted on GitHub + Zenodo ([DOI: 10.5281/zenodo.19362975](https://doi.org/10.5281/zenodo.19362975)) |
| **Functional** | `verify-all.sh` exercises all 15 PoCs with automated pass/fail + checksums |
| **Reproduced** | All findings reproducible on commodity hardware; pre-computed artifacts for expensive operations (RSA factoring, SHA-1 CP collision) |

### What This Artifact Does NOT Include

- **Production APK binaries**: retrievable from AndroZoo using provided SHA-256 hash list
- **Full RSA private keys**: top 32 hex chars redacted per responsible disclosure
- **Live TLS probing**: F14 uses recorded handshake transcripts (no network access needed)
- **CADO-NFS execution**: pre-computed factors provided; full run requires ~2,200 GPU-hours

---

## Claim-to-Script Mapping

| Finding | Claim | PoC Directory | Verify Script | Evidence Class | Runtime |
|---------|-------|---------------|---------------|----------------|---------|
| F1 | MD5 identical-prefix collision in 0.2s | `md5-collision/` | `verify.sh` | A (reproduction) | <1s |
| F2 | SHA-1 identical-prefix collision pair | `sha1-collision/` | `verify-all.sh` (Phase 1) | A (reproduction) | <1s |
| F3 | Alipay cert MD5 collision in 9.12s | `poc-01-md5-cert/` | `verify-alipay-collision.sh` | A (reproduction) | ~10s |
| F4 | RSA-1024 key below NIST threshold | `poc-02-rsa1024-analysis/` | `verify-rsa1024.sh` | A (reproduction) | <5s |
| F5 | Hardcoded DES keys in Alipay SDK | `poc-03-des-bruteforce/` | `verify-des.sh` | A (reproduction) | <5s |
| F6 | MD5 length extension on cert data | `poc-04-md5-length-extension/` | `verify-length-extension.sh` | A (reproduction) | <1s |
| F7 | Janus DEX injection (CVE-2017-13156) | `poc-05-apk-v1-janus/` | `verify-janus.sh` | A (reproduction) | <5s |
| F8 | APK v1 signature scheme rollback | `poc-05-apk-v1-signature-forgery/` + `poc-09-apk-v1-bypass/` | `verify-sig-forgery.sh` + `verify-apk-bypass.sh` | A (reproduction) | <10s |
| F9 | Rogue CA cert via MD5 collision | `poc-06-rogue-cert-forgery/` | `verify-rogue-cert.sh` | A (reproduction) | <5s |
| F10 | Batch GCD factors 28 RSA keys | `poc-07-batch-gcd/` | `verify-batch-gcd.sh` | B (pre-computed) | <10s |
| F11 | SHA-1 chosen-prefix cert collision | `poc-07-sha1-cert-collision/` | `verify-sha1-cert.sh` | C (cost model) | <5s |
| F12 | RSA key reuse (PRNG failure) | `poc-08-weak-random/` | `verify-weak-random.sh` | A (reproduction) | <5s |
| F13 | Symmetric key entropy measurement | `poc-03-des-bruteforce/` | `verify-des.sh` | A (reproduction) | <5s |
| F14 | TLS liveness with factored keys | `poc-10-tls-interception/` | `verify-tls-interception.sh` | B (recorded) | <5s |
| F15 | E2E kill chain ($5K--$8K) | `poc-12-controlled-e2e/` | `verify-controlled-e2e.sh` | A (reproduction) | <30s |

**Evidence classes:** (A) Direct reproduction on evaluator hardware; (B) Pre-computed result with verification; (C) Cost model projection with bounds.

---

## Requirements

### Hardware

- Any x86-64 or ARM64 machine with >= 4 GB RAM
- 2 GB disk space for Docker image
- No GPU required (pre-computed artifacts provided for GPU-intensive operations)

### Software

**Docker (recommended):**
- Docker >= 20.10

**Local:**
- Python >= 3.10
- OpenSSL >= 3.0
- `xxd`, `sha256sum`/`shasum`, standard POSIX utilities
- No root access required

---

## Quick Start

### Docker Workflow

```bash
# Pull and run (all 15 PoCs, ~45 min)
docker pull anon-sub-2026/hash-collision-lab:ccs2026
docker run --rm anon-sub-2026/hash-collision-lab:ccs2026

# Interactive exploration
docker run --rm -it anon-sub-2026/hash-collision-lab:ccs2026 /bin/bash
cd /lab && ls alipay-collision/poc-*/

# Run a single PoC
docker run --rm anon-sub-2026/hash-collision-lab:ccs2026 \
  bash alipay-collision/poc-01-md5-cert/verify-alipay-collision.sh
```

### Local Workflow

```bash
git clone https://github.com/anon-sub-2026/hash-collision-lab
cd hash-collision-lab

# Run all PoCs
bash verify-all.sh

# Run individual PoCs
bash alipay-collision/poc-01-md5-cert/verify-alipay-collision.sh
bash alipay-collision/poc-12-controlled-e2e/verify-controlled-e2e.sh
```

---

## Detailed Reproduction Instructions

### Phase 1: Collision Capability (F1--F2)

**F1 — MD5 collision:** `bash verify.sh` runs FastColl to produce two PDFs with identical MD5 but different SHA-256. Validates the collision toolchain.

**F2 — SHA-1 collision:** Pre-computed SHAttered pair in `sha1-collision/`. Verification: `sha1sum sha1-collision/collision-doc-{A,B}.pdf` (identical SHA-1, different SHA-256).

### Phase 2: Target Analysis (F3--F5, F12--F13)

**F3 — Certificate MD5 collision:** `bash alipay-collision/poc-01-md5-cert/verify-alipay-collision.sh` generates a collision against Alipay's actual certificate DER prefix. Outputs two binary blobs with identical MD5 fingerprints.

**F4 — RSA-1024 analysis:** `bash alipay-collision/poc-02-rsa1024-analysis/verify-rsa1024.sh` extracts the public key from Alipay's signing certificate and verifies it is RSA-1024 (below NIST's 2013 deprecation threshold).

**F5/F13 — DES keys and entropy:** `bash alipay-collision/poc-03-des-bruteforce/verify-des.sh` demonstrates extraction of hardcoded DES keys from the Alipay SDK and measures symmetric key entropy.

**F12 — PRNG failure:** `bash alipay-collision/poc-08-weak-random/verify-weak-random.sh` identifies RSA key reuse across certificates due to PRNG weakness.

### Phase 3: Exploitation (F6--F9)

**F6 — MD5 length extension:** `bash alipay-collision/poc-04-md5-length-extension/verify-length-extension.sh` demonstrates length extension attack on MD5-signed certificate data.

**F7 — Janus injection:** `bash alipay-collision/poc-05-apk-v1-janus/verify-janus.sh` injects a DEX payload into a v1-signed APK while maintaining valid JAR signature.

**F8 — v1 signature bypass:** Two scripts demonstrate the v1-only signing weakness: `verify-sig-forgery.sh` (DEX replacement) and `verify-apk-bypass.sh` (complete bypass).

**F9 — Rogue certificate:** `bash alipay-collision/poc-06-rogue-cert-forgery/verify-rogue-cert.sh` constructs a rogue CA certificate using the MD5 collision from F3.

### Phase 4: Large-Scale Attacks (F10--F11, F14)

**F10 — Batch GCD:** `bash alipay-collision/poc-07-batch-gcd/verify-batch-gcd.sh` verifies pre-computed factors for 28 RSA keys sharing prime factors. Full CADO-NFS runs are not re-executed (each requires ~2,200 GPU-hours); pre-computed factors are verified against the original moduli.

**F11 — SHA-1 cert collision:** `bash alipay-collision/poc-07-sha1-cert-collision/verify-sha1-cert.sh` verifies the cost model for SHA-1 chosen-prefix collision ($5.2K--$7.8K on H100). Pre-computed collision parameters are provided.

**F14 — TLS liveness:** `bash alipay-collision/poc-10-tls-interception/verify-tls-interception.sh` verifies that factored keys correspond to live TLS certificates using recorded handshake transcripts. No live network probing is performed during verification.

### Phase 5: Kill Chain (F15)

**F15 — End-to-end:** `bash alipay-collision/poc-12-controlled-e2e/verify-controlled-e2e.sh` chains SHA-1 certificate collision + Janus injection into a complete attack demonstration on test artifacts. This is the paper's central result: a $5K--$8K end-to-end attack path.

---

## Output Verification

`verify-all.sh` produces:
1. **Console output** with per-PoC PASS/FAIL and timing
2. **JUnit XML** (`verify-results.xml`) for CI integration
3. **SHA-256 checksums** of key artifacts for tamper detection

Expected output: `15/15 PASSED, 0 FAILED`

### Key Artifact Checksums

| Artifact | SHA-256 (first 16 hex) |
|----------|----------------------|
| `alipay-original-cert.der` | `f43fc6ec...` |
| `poc-01-md5-cert/alipay-cert-collision-A.bin` | See `verify-all.sh` output |
| `poc-05-apk-v1-janus/janus-demo.bin` | See `verify-all.sh` output |
| `poc-06-rogue-cert-forgery/rogue-cert.pem` | See `verify-all.sh` output |

---

## Tools Included

| Tool | Version | Purpose |
|------|---------|---------|
| CertAudit v1.0 | Python 3.12 | APK certificate extraction and analysis |
| FastColl | v1.0.0 | MD5 identical-prefix collision generation |
| `audit-certs.py` | v1.0 | Batch certificate cryptographic audit |
| `verify-all.sh` | v1.0 | Master verification suite with JUnit output |

---

## Resource Requirements

| Operation | Time | Hardware | Notes |
|-----------|------|----------|-------|
| Full `verify-all.sh` | ~45 min | Any modern CPU | Excludes CADO-NFS |
| Single PoC (F1--F9) | <30s each | Any modern CPU | |
| RSA factoring (F10) | ~2,200 GPU-hr/key | AWS p4d.24xlarge | Pre-computed provided |
| SHA-1 CP collision (F11) | ~50 GPU-hr | NVIDIA H100 | Cost model only |

---

## Troubleshooting

| Issue | Solution |
|-------|----------|
| `openssl: command not found` | Install OpenSSL 3.x: `apt install openssl` or `brew install openssl` |
| `python3: command not found` | Install Python 3.10+: `apt install python3` |
| Permission denied on scripts | `chmod +x verify-all.sh && find alipay-collision -name "*.sh" -exec chmod +x {} \;` |
| Docker image pull fails | Build locally: `docker build -t hash-collision-lab .` |
| Batch GCD OOM | Reduce dataset in `MEGA_VULNERABLE_sanitized.json` |

---

## License

Code: MIT License
Dataset: CC BY 4.0
Factored key material: Available under NDA to verified researchers
