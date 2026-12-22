#!/bin/bash
# Reproducible build of the Phala (TDX) image, linux/amd64. Same source -> same image digest.
# Usage: BITCOIN_NETWORK=mainnet phala/build-image.sh [tag]
# On an arm64 Mac this runs under emulation and is slow (an x86_64 machine builds it in minutes).
set -euo pipefail
cd "$(dirname "$0")/.."
TAG=${1:-enclave-tdx:${BITCOIN_NETWORK:-regtest}}
export SOURCE_DATE_EPOCH=1765843200   # 2025-12-16 00:00 UTC, fixed forever
BUILDKIT=moby/buildkit:v0.30.0@sha256:0168606be2315b7c807a03b3d8aa79beefdb31c98740cebdffdfeebf31190c9f
docker buildx inspect pool-repro >/dev/null 2>&1 || \
  docker buildx create --name pool-repro --driver docker-container --driver-opt image=$BUILDKIT >/dev/null
OUT=data/phala/${TAG//[:\/]/_}.image.tar
mkdir -p data/phala
docker buildx build --builder pool-repro --platform linux/amd64 ${NO_CACHE:+--no-cache} \
  --build-arg SOURCE_DATE_EPOCH --build-arg BITCOIN_NETWORK="${BITCOIN_NETWORK:-regtest}" --build-arg RELEASE="${RELEASE:-1}" \
  --output "type=docker,dest=$OUT,name=$TAG,rewrite-timestamp=true" \
  -f phala/Dockerfile .
docker load -i "$OUT" >/dev/null
echo "built $TAG ($OUT). Push it to a registry, then: phala/compose.sh <registry/name@sha256:...>"
