#!/bin/sh
# Run from the repository root. Only the output directory is written.
set -eu
[ "$#" = 1 ] && [ ! -e "$1" ] || exit 1
export GOOS=linux GOARCH=amd64 GOAMD64=v1 CGO_ENABLED=0 GOTOOLCHAIN=local
export GOPROXY=off GOWORK=off GOFLAGS='' GOEXPERIMENT=''
[ "$(go env GOVERSION)" = go1.26.0 ] || exit 1
mkdir -m 0755 "$1"
go build -mod=readonly -trimpath -buildvcs=false -ldflags='-s -w -buildid=' -o "$1/capz-guest-observer" ./cmd/guest-observer
install -m 0444 cmd/guest-observer/pin.sh "$1/capz-guest-pin"
install -m 0444 cmd/guest-observer/cloud-final.conf "$1/90-capz-guest.conf"
install -m 0444 cmd/guest-observer/capz_sources/DataSourceEc2.py "$1/DataSourceEc2.py"
install -m 0444 cmd/guest-observer/90-capz-source.cfg "$1/90-capz-source.cfg"
cd "$1"
sha256sum capz-guest-observer capz-guest-pin 90-capz-guest.conf DataSourceEc2.py 90-capz-source.cfg > SHA256SUMS
