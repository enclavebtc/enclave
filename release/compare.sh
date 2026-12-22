#!/bin/bash
# Compares the image you built (phala/build-image.sh enclave-tdx:mainnet-r<n>) with the one the
# enclave runs, taken from the registry by its digest: every layer and the whole configuration.
# Usage: release/compare.sh 13
set -euo pipefail
N=${1:?release number}
cd "$(dirname "$0")/$N"
RUNS=$(sed -n 's/.*"image": "\(.*\)".*/\1/p' values.json)
docker pull --quiet --platform linux/amd64 "$RUNS" >/dev/null
look() { docker image inspect --format '{{json .RootFS.Layers}} {{json .Config}} {{.Architecture}}/{{.Os}}' "$1"; }
BUILT=$(look "enclave-tdx:mainnet-r$N"); RUNNING=$(look "$RUNS")
if [ "$BUILT" = "$RUNNING" ]; then
  echo "SAME: the image built from this source is the image the enclave runs ($RUNS)"
else
  echo "DIFFERENT from $RUNS"; diff <(echo "$BUILT") <(echo "$RUNNING") || true; exit 1
fi
