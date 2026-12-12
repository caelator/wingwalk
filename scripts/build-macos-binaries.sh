#!/usr/bin/env bash
# Shared production flags for the installer and the local release gate.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd -P)"
cd "$root"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$root/target}"
mkdir -p "$CARGO_TARGET_DIR"
target="$(cd "$CARGO_TARGET_DIR" && pwd -P)"
cargo_home="${CARGO_HOME:-$HOME/.cargo}"

# Cargo separates encoded arguments with ASCII 31, so spaces in paths survive.
# rustc uses the last matching prefix. Map specific source trees after HOME.
flags="${CARGO_ENCODED_RUSTFLAGS:-}"
if [[ -z "${CARGO_ENCODED_RUSTFLAGS+x}" && -n "${RUSTFLAGS:-}" ]]; then
    read -r -a extra <<< "$RUSTFLAGS"
    printf -v flags '%s\037' "${extra[@]}"
    flags="${flags%$'\037'}"
fi
for mapping in "$HOME=/build" "$cargo_home=/cargo" "$root=/wingwalk" "$target=/target"; do
    flags="${flags:+$flags$'\037'}--remap-path-prefix=$mapping"
done
CARGO_ENCODED_RUSTFLAGS="$flags" cargo build --locked --release \
    -p wingwalk-app -p wingwalk-cli -p wingwalk-nmh --bins

# Keep SwiftPM from emitting local object paths into the Mach-O debug map.
swift build -c release --package-path "$root/swift/WingwalkHelper" \
    -debug-info-format none -Xswiftc -file-prefix-map -Xswiftc "$root=/wingwalk"
