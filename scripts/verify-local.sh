#!/usr/bin/env bash
# Wingwalk v2 Local-First Tiered Verification Pipeline (Zero Hosted CI / Zero .github/workflows)
# Usage:
#   ./scripts/verify-local.sh [--tier a|b|c|d]
#
# Tiers:
#   a (<10s)  : Inner loop — rustfmt, workspace unit tests, web typecheck+test, swift test, ratchet verify
#   b (<45s)  : Pre-push   — Tier A + clippy -D warnings, v2 feature matrix, flightdeck example, canonical bins,
#                            fuzz corpus suite, web build, strict ChaosAgent custom audit (0 findings)
#   c (<3m)   : Full suite — Tier B + full workspace integration tests (--all-features & --no-default-features),
#                            cargo doc, shell script syntax
#   d (long)  : Release    — Tier C + release fail-closed kill-switch tests, release builds (Rust + Swift),
#                            clean-room retirement & hygiene audit

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

# Clause 3: always share CARGO_TARGET_DIR across worktrees/invocations (defaulting to repo target/)
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${ROOT_DIR}/target}"
if [[ -z "${RUSTC_WRAPPER:-}" ]] && command -v sccache >/dev/null 2>&1; then
    export RUSTC_WRAPPER="sccache"
fi

TIER="b"

usage() {
    cat <<'EOF'
Usage: scripts/verify-local.sh [OPTIONS]

Options:
  -t, --tier <a|b|c|d>   Verification tier to run (default: b)
                           a: fast inner-loop (<10s)
                           b: pre-push gate (<45s)
                           c: full cross-stack suite (<3m)
                           d: release, kill-switch & clean-room hygiene
  -h, --help             Show this help message

Environment:
  CARGO_TARGET_DIR       Shared Cargo build cache (default: <repo>/target)
  RUSTC_WRAPPER          Compiler cache wrapper (auto-uses sccache if installed)
  WINGWALK_LOCAL_OUTPUT  Empty directory to retain the Tier D macOS test app (optional)
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -t|--tier)
            [[ $# -ge 2 ]] || { echo "error: --tier requires an argument (a|b|c|d)" >&2; exit 2; }
            TIER="$(printf '%s' "$2" | tr '[:upper:]' '[:lower:]')"
            shift 2
            ;;
        --tier=*)
            TIER="$(printf '%s' "${1#*=}" | tr '[:upper:]' '[:lower:]')"
            shift
            ;;
        --strict-chaosagent)
            # Retained as a no-op compatibility flag (v2 custom audit is always strict: 0 findings).
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown option '$1'" >&2
            usage >&2
            exit 2
            ;;
    esac
done

case "${TIER}" in
    a|b|c|d) ;;
    *)
        echo "error: invalid tier '${TIER}' (expected a, b, c, or d)" >&2
        exit 2
        ;;
esac
TIER_UPPER="$(printf '%s' "${TIER}" | tr '[:lower:]' '[:upper:]')"

TOTAL_START="$(date +%s)"
STEPS_PASSED=0

run_step() {
    local label="$1"
    shift
    local t0 t1 elapsed
    t0="$(date +%s)"
    printf '\n==> [%s] %s\n' "${TIER_UPPER}" "${label}"
    "$@"
    t1="$(date +%s)"
    elapsed=$((t1 - t0))
    STEPS_PASSED=$((STEPS_PASSED + 1))
    printf '    PASS (%ss): %s\n' "${elapsed}" "${label}"
}

assert_no_hosted_ci() {
    if [[ -d "${ROOT_DIR}/.github/workflows" ]]; then
        echo "FAIL: forbidden .github/workflows/ directory detected (standing clean-room rule)" >&2
        exit 1
    fi
}

run_web_typecheck_and_test() {
    if [[ ! -f "${ROOT_DIR}/web/package.json" ]]; then
        echo "FAIL: web/package.json not found" >&2
        return 1
    fi
    if [[ ! -d "${ROOT_DIR}/web/node_modules" ]]; then
        echo "error: web/node_modules missing; run 'npm --prefix web ci' first" >&2
        return 1
    fi
    npm --prefix "${ROOT_DIR}/web" run typecheck
    npm --prefix "${ROOT_DIR}/web" test
}

run_web_build() {
    npm --prefix "${ROOT_DIR}/web" run build
}

run_swift_tests() {
    if [[ "$(uname -s)" != "Darwin" ]]; then
        echo "skip: Swift helper tests require macOS"
        return 0
    fi
    if [[ ! -f "${ROOT_DIR}/swift/WingwalkHelper/Package.swift" ]] || ! command -v swift >/dev/null 2>&1; then
        if [[ "${TIER}" == "a" ]]; then
            echo "skip (Tier A only): swift/WingwalkHelper or swift toolchain unavailable" >&2
            return 0
        fi
        echo "FAIL: swift toolchain and swift/WingwalkHelper/Package.swift are required on macOS for Tier ${TIER_UPPER}" >&2
        exit 1
    fi
    local clt_fw="/Library/Developer/CommandLineTools/Library/Developer/Frameworks"
    if [[ -d "${clt_fw}" ]]; then
        swift test --package-path "${ROOT_DIR}/swift/WingwalkHelper" \
            --enable-swift-testing --disable-xctest \
            -Xswiftc -F -Xswiftc "${clt_fw}"
    else
        swift test --package-path "${ROOT_DIR}/swift/WingwalkHelper" \
            --enable-swift-testing --disable-xctest
    fi
}

run_macos_package() (
    local scratch dest bundle notices
    scratch="$(mktemp -d "${TMPDIR:-/tmp}/ww-package.XXXXXX")"
    trap 'rm -rf "$scratch"' EXIT
    dest="${WINGWALK_LOCAL_OUTPUT:-$scratch/package}"
    bundle="$dest/Wingwalk.app"
    notices="$bundle/Contents/Resources/Notices"
    node scripts/check-macos-assets.mjs web/dist "$(node -p "require('./web/package.json').version")" > "$scratch/assets.json"
    scripts/install-macos-app.sh --local-output "$dest"
    cmp "$scratch/assets.json" "$bundle/Contents/Resources/web-assets.json"

    # Exercise the rejection paths without modifying the signed app.
    printf '\0%s\0' "$ROOT_DIR/crates/example.rs" > "$scratch/leak"
    if node scripts/check-macos-paths.mjs "$scratch/leak" > "$scratch/path.log" 2>&1; then
        echo "FAIL: embedded local source path accepted" >&2
        return 1
    fi
    grep -q 'Embedded local build path' "$scratch/path.log"
    cp -R "$notices" "$scratch/Notices"
    printf 'tampered' >> "$scratch/Notices/THIRD-PARTY-NOTICES.txt"
    if node scripts/macos-notices.mjs --check "$scratch/Notices" > "$scratch/notice.log" 2>&1; then
        echo "FAIL: modified third-party notices accepted" >&2
        return 1
    fi
    grep -q 'Incorrect notice THIRD-PARTY-NOTICES.txt' "$scratch/notice.log"
    if scripts/install-macos-app.sh --verify-distribution "$bundle" > "$scratch/verify.log" 2>&1; then
        echo "FAIL: ad hoc test app accepted for public distribution" >&2
        return 1
    fi
    grep -q 'expected timestamped Developer ID' "$scratch/verify.log"
)

run_chaosagent_ratchet() {
    if ! command -v chaosagent >/dev/null 2>&1; then
        if [[ "${TIER}" == "a" ]]; then
            echo "skip (Tier A only): chaosagent binary absent from PATH" >&2
            return 0
        fi
        echo "FAIL: chaosagent CLI is required for Tier ${TIER_UPPER} ratchet verification (fail-closed)" >&2
        exit 1
    fi
    chaosagent ratchet verify --strict
}

run_chaosagent_custom_audit() {
    if ! command -v chaosagent >/dev/null 2>&1; then
        echo "FAIL: chaosagent CLI is required for Tier ${TIER_UPPER} static security audit (fail-closed)" >&2
        exit 1
    fi
    chaosagent audit --repo "${ROOT_DIR}" --packs custom --fail-on low
}

run_script_checks() {
    for sh in "${ROOT_DIR}"/scripts/*.sh; do
        [[ -f "${sh}" ]] && /bin/bash -n "${sh}"
    done
}

run_clean_room_hygiene() {
    assert_no_hosted_ci
    if git ls-files --error-unmatch HANDOFF.md >/dev/null 2>&1; then
        echo "FAIL: HANDOFF.md must not be tracked in git" >&2
        exit 1
    fi
    if [[ -e "${ROOT_DIR}/extension" ]]; then
        echo "FAIL: retired legacy extension/ directory still exists" >&2
        exit 1
    fi
    if [[ -e "${ROOT_DIR}/swift/wingwalk-helper" ]]; then
        echo "FAIL: retired legacy swift/wingwalk-helper/ directory still exists" >&2
        exit 1
    fi
}

echo "Wingwalk v2 Local Verification — Tier ${TIER_UPPER} (CARGO_TARGET_DIR=${CARGO_TARGET_DIR})"
assert_no_hosted_ci

# ---- Tier A (<10s fast inner-loop) ----
run_step "Rust formatting (cargo fmt --all -- --check)" cargo fmt --all -- --check
run_step "Rust workspace unit tests (--workspace --lib)" cargo test --locked --workspace --lib
run_step "Web production bundle build" run_web_build
run_step "Web TypeScript typecheck & unit tests" run_web_typecheck_and_test
run_step "Swift WingwalkHelper tests" run_swift_tests
run_step "ChaosAgent custom ratchet fixtures" run_chaosagent_ratchet

if [[ "${TIER}" == "a" ]]; then
    TOTAL_END="$(date +%s)"
    printf '\nALL TIER A CHECKS PASSED (%d steps in %ss)\n' "${STEPS_PASSED}" "$((TOTAL_END - TOTAL_START))"
    exit 0
fi

# ---- Tier B (<45s pre-push gate) ----
run_step "Rust workspace Clippy (-D warnings)" cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
run_step "Facade feature matrix: -p wingwalk --no-default-features" cargo check --locked -p wingwalk --all-targets --no-default-features
run_step "Facade feature matrix: -p wingwalk --all-features" cargo check --locked -p wingwalk --all-targets --all-features
run_step "Canonical binaries check (wingwalk, wingwalk-app, wingwalk-nmh)" cargo check --locked -p wingwalk-cli -p wingwalk-app -p wingwalk-nmh --bins
run_step "FlightDeck example check (--example flightdeck --all-features)" cargo check --locked --example flightdeck --all-features
run_step "Fuzz corpus & mutation suite (7 targets, offline)" cargo test --locked --manifest-path fuzz/Cargo.toml --offline
run_step "Security invariant integration tests (v2_security_invariants)" cargo test --locked --test v2_security_invariants --all-features
run_step "ChaosAgent custom static audit (WW-SEC-001..046, 0 findings)" run_chaosagent_custom_audit

if [[ "${TIER}" == "b" ]]; then
    TOTAL_END="$(date +%s)"
    printf '\nALL TIER B CHECKS PASSED (%d steps in %ss)\n' "${STEPS_PASSED}" "$((TOTAL_END - TOTAL_START))"
    exit 0
fi

# ---- Tier C (<3m full cross-stack suite) ----
run_step "Full workspace tests (--workspace --all-features)" cargo test --locked --workspace --all-features
run_step "Facade tests (--no-default-features)" cargo test --locked -p wingwalk --no-default-features
run_step "Workspace rustdoc (cargo doc --locked --no-deps)" cargo doc --locked --workspace --no-deps
run_step "Shell script syntax checks" run_script_checks

if [[ "${TIER}" == "c" ]]; then
    TOTAL_END="$(date +%s)"
    printf '\nALL TIER C CHECKS PASSED (%d steps in %ss)\n' "${STEPS_PASSED}" "$((TOTAL_END - TOTAL_START))"
    exit 0
fi

# ---- Tier D (release, kill-switch & clean-room hygiene) ----
run_step "Release fail-closed kill-switch tests (wingwalk-egui + wingwalk)" bash -c 'cargo test --locked --release -p wingwalk-egui && cargo test --locked --release -p wingwalk --lib'
if [[ "$(uname -s)" == "Darwin" ]]; then
    run_step "Release Rust and Swift builds, staged app, path, notice and distribution checks" run_macos_package
else
    run_step "Release canonical binaries build" cargo build --locked --release -p wingwalk-cli -p wingwalk-app -p wingwalk-nmh --bins
fi
run_step "Clean-room retirement checks" run_clean_room_hygiene
if [[ "$(uname -s)" == "Darwin" ]]; then
    run_step "Reversible package replacement fixtures" bash scripts/test-macos-install.sh
fi
run_step "Git candidate and clean-room content audit" "$CARGO_TARGET_DIR/release/wingwalk" security audit --workspace "$ROOT_DIR"

TOTAL_END="$(date +%s)"
printf '\nALL TIER D CHECKS PASSED (%d steps in %ss)\n' "${STEPS_PASSED}" "$((TOTAL_END - TOTAL_START))"
