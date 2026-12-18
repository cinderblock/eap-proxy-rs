#!/bin/sh
# Integration tests (Linux; on Windows run it in WSL). Builds the binary, then runs tests/integration.py inside a
# throwaway network namespace that `unshare` makes as an unprivileged user, so nothing touches the host's interfaces.
# A mount namespace with a fresh sysfs lets /sys/class/net show that namespace's interfaces.
#
#   tests/run.sh                      build target/debug/eap-proxy and test it
#   EAP_PROXY_BIN=path tests/run.sh   test an existing binary (CI tests each release build this way)
set -eu
cd "$(dirname "$0")/.."
if [ -z "${EAP_PROXY_BIN:-}" ]; then
	cargo build --quiet
	EAP_PROXY_BIN="${CARGO_TARGET_DIR:-target}/debug/eap-proxy"
fi
export EAP_PROXY_BIN
exec unshare --map-root-user --net --mount sh -c '
	mount -t sysfs sysfs /sys &&
	exec env EAP_PROXY_NETNS=1 python3 -m unittest -v tests/integration.py "$@"
' sh "$@"
