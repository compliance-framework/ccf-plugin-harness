#!/usr/bin/env bash
# The setup script of the Environment emulated: an emulator with the proxy before it. The Environment object of the
# factory embeds it. It takes the harness and its tools out of the harness image, since the daemon can pull on every
# machine and for both architectures. The version components of the task are FACTORY_VERSION_*, which harness reads itself.
# The down script is: harness env down
set -euo pipefail
: "${FACTORY_VERSION_HARNESS:?}"
[[ $FACTORY_VERSION_HARNESS =~ ^[0-9A-Za-z._-]+$ ]] || { echo "bad harness version" >&2; exit 2; }
image="ghcr.io/compliance-framework/ccf-plugin-harness:$FACTORY_VERSION_HARNESS"
id="$(docker create "$image")"
trap 'docker rm "$id" >/dev/null' EXIT
for program in harness harness-policy; do
  sudo docker cp "$id:/$program" "/usr/local/bin/$program"
done
for tool in opa goreleaser gooci; do
  sudo docker cp "$id:/tools/$tool" "/usr/local/bin/$tool"
done
sudo install -d -o "$(id -u)" -g "$(id -g)" /work/emu
harness env up emulated
