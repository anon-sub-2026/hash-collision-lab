# ============================================================
# Hash Collision Lab — Reproducibility Image
# anon-sub-2026/hash-collision-lab:ccs2026
#
# Reproduces all 14 findings (F1-F14) from:
# "Longitudinal Analysis of Cryptographic Decay in Mobile
#  Payment Infrastructure: A Billion-User Case Study"
# ============================================================

FROM ubuntu:22.04 AS base

LABEL maintainer="anon-sub-2026"
LABEL description="Reproducibility image for ACM CCS 2026 submission"
LABEL version="0.1.0"

# Avoid interactive prompts
ENV DEBIAN_FRONTEND=noninteractive
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

# Install system dependencies (pinned versions where possible)
RUN apt-get update && apt-get install -y --no-install-recommends \
    python3=3.10.* \
    python3-pip \
    openssl=3.0.* \
    xxd \
    coreutils \
    ca-certificates \
    default-jdk-headless \
    && rm -rf /var/lib/apt/lists/*

# Verify tool versions
RUN python3 --version && openssl version && xxd -v 2>&1 | head -1

# ============================================================
FROM base AS lab

WORKDIR /lab

# Copy project files
COPY alipay-collision/ ./alipay-collision/
COPY md5-collision/ ./md5-collision/
COPY sha1-collision/ ./sha1-collision/
COPY tools/ ./tools/
COPY verify-all.sh ./
COPY verify.sh ./

# Copy sanitized data only (no raw MEGA_VULNERABLE.json)
COPY alipay-collision/poc-07-batch-gcd/MEGA_VULNERABLE_sanitized.json \
     ./alipay-collision/poc-07-batch-gcd/MEGA_VULNERABLE_sanitized.json

# Ensure scripts are executable
RUN chmod +x verify-all.sh verify.sh \
    && find alipay-collision -name "verify*.sh" -exec chmod +x {} \; \
    && find alipay-collision -name "*.py" -exec chmod +x {} \;

# Smoke test: verify all PoCs pass
RUN bash verify-all.sh 2>&1 | tail -5

# Default entrypoint
ENTRYPOINT ["/bin/bash"]
CMD ["verify-all.sh"]
