# Sourced by mixed-protocol tests. Read the build stamp so direct script
# runs also work after switching modes without cleaning the old H3 client.
MAGNUS_TEST_HTTP3=$(<"$project_dir/build/http3.stamp")
export MAGNUS_TEST_HTTP3
http3_enabled() { [[ $MAGNUS_TEST_HTTP3 == on ]]; }
if ! http3_enabled; then
  echo "SKIP ${0##*/} HTTP/3 cases (HTTP3=off)"
fi

set_quic_args() {
  quic_args=()
  if http3_enabled; then quic_args=(--quic-port "$1"); fi
}

quic_config() {
  if http3_enabled; then echo "quic_listen = $1"; fi
}
