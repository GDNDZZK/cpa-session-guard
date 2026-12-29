#!/usr/bin/env bash
set -euo pipefail

tag=$1
builder=golang:1.27.5-bookworm@sha256:d0734662b38262ef9459e5e277c06ecc8764b0e0fe423832aad928f1be565a65
host=eceasy/cli-proxy-api:v8.1.39@sha256:dedb947a87a7a62961422520cd47e6bc604971b196a5ec72e2245c5054977b3e
work=$RUNNER_TEMP/guard

bash scripts/check.sh repo
mkdir "$work"
docker run --rm -i -v "$PWD:/src:ro" -v "$work:/out" -w /src \
    -e GOTOOLCHAIN=local -e CGO_ENABLED=1 "$builder" bash -seu -o pipefail -- "$tag" <<'BUILD'
git config --global --add safe.directory /src
apt-get update
apt-get install -y --no-install-recommends gcc-aarch64-linux-gnu libc6-dev-arm64-cross
bash scripts/check.sh go
bash scripts/package.sh build "$1" /out/dist
go test -mod=readonly -c -o /out/integration.test ./integration
BUILD

# Exercise the shipped amd64 plugin, not a second build. Reject skipped tests.
prefix=cpa-session-guard-$tag
tar -C "$work" -xzf "$work/dist/$prefix-linux-amd64.tar.gz" --strip-components=1 "$prefix/cpa-session-guard.so"
docker run --rm --network none -v "$work:/test:ro" \
    -e CPA_BIN=/CLIProxyAPI/CLIProxyAPI -e GUARD_SO=/test/cpa-session-guard.so \
    "$host" /test/integration.test -test.v -test.run '^TestCPA8139$' -test.timeout 5m | tee "$work/test.log"
grep -q '^--- PASS: TestCPA8139 ' "$work/test.log"
