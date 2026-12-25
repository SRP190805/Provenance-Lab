#!/bin/sh
# Downloads cosign v2.6.1 (Linux x86-64) and checks it against a pinned hash.
# Other platforms: install cosign 2.6.x yourself and set COSIGN=/path/to/cosign
set -e
cd "$(dirname "$0")"
curl -sSfL -o cosign https://github.com/sigstore/cosign/releases/download/v2.6.1/cosign-linux-amd64
echo "064954c5d8c7e3b28188eee5b1727b31c411550bc5fefd41aa672d3c761d103a  cosign" | sha256sum -c -
chmod +x cosign
