#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: ./scripts/install-macos-app.sh [OPTIONS]

Builds and installs Wingwalk.app with inside-out code signing and SwiftPM wingwalk-helper.

OPTIONS:
  --install-nmh <extension-id>  Install Chrome/Chromium/Brave/Arc Native Messaging Host
                                manifest (com.walkthewing.wingwalk.json) pinned to the
                                given 32-char Chrome extension ID (a-p).
  --local-output <dir>          Stage an ad hoc test app in an empty directory.
                                No installation, keychain lookup or submission.
  --distribution-output <dir>   Build a Developer ID candidate in an empty directory.
                                No installation or notarization submission.
  --verify-distribution <app>   Verify signatures, hardened runtime, stapling and Gatekeeper.
  -h, --help                    Show this help message and exit.

ENVIRONMENT:
  WINGWALK_APP_DIR              Target Applications dir (default: "$HOME/Applications")
  WINGWALK_CODESIGN_IDENTITY    Signing identity (auto-detects "Wingwalk Local Dev",
                                else falls back to ad-hoc "-" with TCC reset warning)
  CARGO_TARGET_DIR              Shared Cargo target directory (default: "<repo>/target")
EOF
}

NMH_EXTENSION_ID=""
OUTPUT_DIR=""
PUBLIC_BUILD=false
VERIFY_DIST=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --local-output|--distribution-output|--verify-distribution)
            [[ $# -ge 2 && -n "$2" ]] || { echo "error: $1 requires a path." >&2; exit 2; }
            [[ -z "$OUTPUT_DIR$VERIFY_DIST" ]] || { echo "error: conflicting output or verification modes." >&2; exit 2; }
            if [[ "$1" == --verify-distribution ]]; then
                VERIFY_DIST="$2"
            else
                OUTPUT_DIR="$2"
                if [[ "$1" == --distribution-output ]]; then PUBLIC_BUILD=true; fi
            fi
            shift 2
            ;;
        --install-nmh)
            if [[ $# -lt 2 ]]; then
                echo "error: --install-nmh requires a 32-character Chrome extension ID." >&2
                exit 2
            fi
            NMH_EXTENSION_ID="$2"
            shift 2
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

if [[ -n "${NMH_EXTENSION_ID}" ]]; then
    if [[ ! "${NMH_EXTENSION_ID}" =~ ^[a-p]{32}$ ]]; then
        echo "error: invalid Chrome extension ID '${NMH_EXTENSION_ID}' (expected 32 lowercase characters a-p)." >&2
        exit 2
    fi
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_BASE_DIR="${WINGWALK_APP_DIR:-$HOME/Applications}"
TARGET_DIR="${CARGO_TARGET_DIR:-${ROOT_DIR}/target}"

verify_public_signatures() {
    local bundle="$1" part details
    for part in "$bundle" "$bundle/Contents/MacOS/"{Wingwalk,wingwalk-cli,wingwalk-helper,wingwalk-nmh}; do
        codesign --verify --strict "$part"
        details="$(codesign -dv --verbose=4 "$part" 2>&1)"
        if [[ "$details" != *"Authority=Developer ID Application:"* ||
              "$details" != *"runtime)"* || "$details" != *"Timestamp="* ]]; then
            echo "error: expected timestamped Developer ID and hardened runtime for $part" >&2
            return 1
        fi
    done
}

verify_contents() {
    node "$ROOT_DIR/scripts/check-macos-paths.mjs" "$1"
    node "$ROOT_DIR/scripts/macos-notices.mjs" --check "$1/Contents/Resources/Notices"
}

if [[ -n "$NMH_EXTENSION_ID" && -n "$OUTPUT_DIR$VERIFY_DIST" ]]; then
    echo "error: package and verification modes cannot install a native host." >&2
    exit 2
fi
if [[ -n "$VERIFY_DIST" ]]; then
    verify_public_signatures "$VERIFY_DIST"
    verify_contents "$VERIFY_DIST"
    xcrun stapler validate "$VERIFY_DIST"
    spctl --assess --type execute --verbose=4 "$VERIFY_DIST"
    exit 0
fi
if [[ "$PUBLIC_BUILD" == true && "${WINGWALK_CODESIGN_IDENTITY:-}" != "Developer ID Application: "* ]]; then
    echo "error: distribution requires an explicit Developer ID Application identity." >&2
    exit 2
fi
if [[ -n "$OUTPUT_DIR" ]]; then
    APP_BASE_DIR="$OUTPUT_DIR"
fi
mkdir -p "$APP_BASE_DIR"
APP_BASE_DIR="$(cd "$APP_BASE_DIR" && pwd -P)"
APP_BUNDLE="${APP_BASE_DIR}/Wingwalk.app"
cd "${ROOT_DIR}"

if [[ ! -f "${ROOT_DIR}/swift/WingwalkHelper/Package.swift" ]] || ! command -v swift >/dev/null 2>&1; then
    echo "error: swift/WingwalkHelper/Package.swift and swift toolchain are required on macOS (fail-closed)." >&2
    exit 1
fi

if [[ -z "$OUTPUT_DIR" ]]; then
    swift scripts/macos-install.swift --recover "$APP_BASE_DIR"
elif [[ -n "$(find "$APP_BASE_DIR" -mindepth 1 -maxdepth 1 -print -quit)" ]]; then
    echo "error: package output directory must be empty." >&2
    exit 1
fi

TMP_DIR="$(mktemp -d "${APP_BASE_DIR}/.wingwalk-stage.XXXXXX")"
chmod 700 "${TMP_DIR}"
cleanup() { rm -rf "${TMP_DIR}"; }
trap cleanup EXIT

# Build from the current sources (including design/tokens.json) even if dist/
# exists. A timestamp heuristic misses deleted files and restored checkouts.
if ! command -v npm >/dev/null || [[ ! -d web/node_modules ]]; then
    echo "error: missing npm or web dependencies. Run (cd web && npm ci) first." >&2
    exit 1
fi
APP_VERSION="$(node -p "require('./web/package.json').version")"
[[ "$APP_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "error: invalid package version" >&2; exit 1; }
for package in Cargo.toml crates/wingwalk-{app,cli,nmh}/Cargo.toml; do
    if ! grep -Fxq "version = \"$APP_VERSION\"" "$package"; then
        echo "error: version mismatch in $package, expected $APP_VERSION" >&2
        exit 1
    fi
done
(cd web && npm run build)
node scripts/check-macos-assets.mjs web/dist "$APP_VERSION" > "$TMP_DIR/assets.json"

echo "Building release Wingwalk binaries and Swift helper..."
export CARGO_TARGET_DIR="${TARGET_DIR}"
scripts/build-macos-binaries.sh

ICON_SRC="${ROOT_DIR}/web/dist/extension/icons/icon-128.png"
command -v sips >/dev/null && command -v iconutil >/dev/null ||
    { echo "error: sips and iconutil are required for AppIcon.icns" >&2; exit 1; }

ICONSET_DIR="${TMP_DIR}/AppIcon.iconset"
if [[ -s "${ICON_SRC}" ]]; then
    echo "Generating Wingwalk app icon from ${ICON_SRC}..."
    mkdir -p "${ICONSET_DIR}"
    for spec in \
        "16 icon_16x16.png" \
        "32 icon_16x16@2x.png" \
        "32 icon_32x32.png" \
        "64 icon_32x32@2x.png" \
        "128 icon_128x128.png" \
        "256 icon_128x128@2x.png" \
        "256 icon_256x256.png" \
        "512 icon_256x256@2x.png" \
        "512 icon_512x512.png" \
        "1024 icon_512x512@2x.png"
    do
        px="${spec%% *}"
        name="${spec#* }"
        sips -z "${px}" "${px}" "${ICON_SRC}" --out "${ICONSET_DIR}/${name}" >/dev/null
    done
fi

echo "Packaging ${APP_BUNDLE}..."
STAGE_APP="${TMP_DIR}/Wingwalk.app"
mkdir -p "${STAGE_APP}/Contents/MacOS" "${STAGE_APP}/Contents/Resources"

cp "${TARGET_DIR}/release/wingwalk-app" "${STAGE_APP}/Contents/MacOS/Wingwalk"
chmod 755 "${STAGE_APP}/Contents/MacOS/Wingwalk"

# Distinct case-insensitive filename on macOS APFS so CLI never clobbers CFBundleExecutable `Wingwalk`.
CLI_DST="${STAGE_APP}/Contents/MacOS/wingwalk-cli"
cp "${TARGET_DIR}/release/wingwalk" "${CLI_DST}"
chmod 755 "${CLI_DST}"

NMH_DST="${STAGE_APP}/Contents/MacOS/wingwalk-nmh"
cp "${TARGET_DIR}/release/wingwalk-nmh" "${NMH_DST}"
chmod 755 "${NMH_DST}"

HELPER_DST="${STAGE_APP}/Contents/MacOS/wingwalk-helper"
HELPER_BIN="$(swift build -c release --package-path "${ROOT_DIR}/swift/WingwalkHelper" --show-bin-path)/wingwalk-helper"
if [[ ! -f "${HELPER_BIN}" ]]; then
    echo "error: built wingwalk-helper binary not found after swift build." >&2
    exit 1
fi
cp "${HELPER_BIN}" "${HELPER_DST}"
chmod 755 "${HELPER_DST}"

iconutil -c icns "${ICONSET_DIR}" -o "${STAGE_APP}/Contents/Resources/AppIcon.icns"
[[ -s "$STAGE_APP/Contents/Resources/AppIcon.icns" ]] || exit 1

cp -R "${ROOT_DIR}/web/dist/studio-ui" "${STAGE_APP}/Contents/Resources/studio-ui"
cp -R "${ROOT_DIR}/web/dist/auth-page" "${STAGE_APP}/Contents/Resources/auth-page"
cp -R "${ROOT_DIR}/web/dist/extension" "${STAGE_APP}/Contents/Resources/extension"
cp -R "${ROOT_DIR}/web/dist/widget" "${STAGE_APP}/Contents/Resources/widget"

node scripts/check-macos-assets.mjs "$STAGE_APP/Contents/Resources" "$APP_VERSION" > "$STAGE_APP/Contents/Resources/web-assets.json"
cmp "$TMP_DIR/assets.json" "$STAGE_APP/Contents/Resources/web-assets.json"
node scripts/macos-notices.mjs "$STAGE_APP/Contents/Resources/Notices"

printf 'APPL????' > "${STAGE_APP}/Contents/PkgInfo"

cat > "${STAGE_APP}/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleDisplayName</key>
    <string>Wingwalk Control Center</string>
    <key>CFBundleExecutable</key>
    <string>Wingwalk</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundleIdentifier</key>
    <string>io.wingwalk.control-center</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>Wingwalk</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>${APP_VERSION}</string>
    <key>CFBundleVersion</key>
    <string>4</string>
    <key>LSMinimumSystemVersion</key>
    <string>13.0</string>
    <key>NSAccessibilityUsageDescription</key>
    <string>Wingwalk inspects the frontmost application window title to route visual bug captures to the active project.</string>
    <key>NSAppleEventsUsageDescription</key>
    <string>Wingwalk opens chrome://extensions in Google Chrome to guide browser extension setup.</string>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSMicrophoneUsageDescription</key>
    <string>Wingwalk captures optional spoken bug descriptions during Watch Me sessions.</string>
    <key>NSScreenCaptureUsageDescription</key>
    <string>Wingwalk captures regions and live ScreenCaptureKit frames of your apps for visual AI repair.</string>
    <key>NSSpeechRecognitionUsageDescription</key>
    <string>Wingwalk uses strictly on-device macOS Speech Recognition to transcribe optional Watch Me narration.</string>
    <key>NSSupportsAutomaticGraphicsSwitching</key>
    <true/>
</dict>
</plist>
PLIST
plutil -lint "${STAGE_APP}/Contents/Info.plist"

# Resolve code-signing identity: explicit env -> "Wingwalk Local Dev" -> ad-hoc fallback with warning.
SIGN_IDENTITY=""
if [[ -n "$OUTPUT_DIR" && "$PUBLIC_BUILD" == false ]]; then
    SIGN_IDENTITY="-"
elif [[ -n "${WINGWALK_CODESIGN_IDENTITY:-}" ]]; then
    SIGN_IDENTITY="${WINGWALK_CODESIGN_IDENTITY}"
elif command -v security >/dev/null 2>&1 \
    && security find-identity -v -p codesigning 2>/dev/null | grep -Fq '"Wingwalk Local Dev"'; then
    SIGN_IDENTITY="Wingwalk Local Dev"
else
    SIGN_IDENTITY="-"
    echo "warning: using ad-hoc signature ('-'); macOS TCC permissions may reset on rebuild." >&2
    echo "hint: run ./scripts/create-local-codesign-cert.sh once to create a stable 'Wingwalk Local Dev' identity." >&2
fi

ENTITLEMENTS_PLIST="${TMP_DIR}/entitlements.plist"
cat > "${ENTITLEMENTS_PLIST}" <<'ENTITLEMENTS'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.automation.apple-events</key>
    <true/>
    <key>com.apple.security.device.audio-input</key>
    <true/>
</dict>
</plist>
ENTITLEMENTS

SIGN_ARGS=(--force --sign "$SIGN_IDENTITY")
if [[ -n "$OUTPUT_DIR" ]]; then
    SIGN_ARGS+=(--options runtime)
    if [[ "$PUBLIC_BUILD" == true ]]; then SIGN_ARGS+=(--timestamp); fi
fi
echo "Inside-out code signing with identity '${SIGN_IDENTITY}'..."
codesign "${SIGN_ARGS[@]}" --entitlements "${ENTITLEMENTS_PLIST}" "${HELPER_DST}"
codesign "${SIGN_ARGS[@]}" "${NMH_DST}"
codesign "${SIGN_ARGS[@]}" "${CLI_DST}"
codesign "${SIGN_ARGS[@]}" --entitlements "${ENTITLEMENTS_PLIST}" "${STAGE_APP}"

echo "Verifying strict inside-out signatures..."
codesign --verify --strict "${HELPER_DST}"
codesign --verify --strict "${NMH_DST}"
codesign --verify --strict "${CLI_DST}"
codesign --verify --strict "${STAGE_APP}/Contents/MacOS/Wingwalk"
codesign --verify --strict "${STAGE_APP}"
verify_contents "$STAGE_APP"

if [[ -n "$OUTPUT_DIR" ]]; then
    if [[ "$PUBLIC_BUILD" == true ]]; then verify_public_signatures "$STAGE_APP"; fi
    [[ ! -e "$APP_BUNDLE" ]] || { echo "error: distribution path already exists." >&2; exit 1; }
    mv "$STAGE_APP" "$APP_BUNDLE"
    if [[ "$PUBLIC_BUILD" == true ]]; then
        echo "Signed candidate at $APP_BUNDLE. Notarization, stapling, Gatekeeper and clean-machine launch remain outstanding."
    else
        echo "Ad hoc test build at $APP_BUNDLE. Do not distribute."
    fi
    exit 0
fi

# Prepare and verify every companion before replacing the app or any other target.
REPLACEMENTS=(--install "$APP_BASE_DIR")
if [[ -d "${HOME}/.cargo/bin" ]]; then
    for bin in wingwalk wingwalk-app wingwalk-nmh; do
        dst_tmp="${TMP_DIR}/${bin}"
        cp "${TARGET_DIR}/release/${bin}" "$dst_tmp"
        chmod 755 "$dst_tmp"
        codesign "${SIGN_ARGS[@]}" "$dst_tmp"
        codesign --verify --strict "$dst_tmp"
        REPLACEMENTS+=("$dst_tmp" "${HOME}/.cargo/bin/${bin}")
    done
fi

json_escape() {
    local s="$1"
    if [[ "${s}" == *$'\n'* || "${s}" == *$'\r'* ]]; then
        echo "error: control characters are disallowed in JSON string values." >&2
        exit 2
    fi
    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    s="${s//$'\t'/\\t}"
    printf '%s' "${s}"
}

if [[ -n "${NMH_EXTENSION_ID}" ]]; then
    NMH_HOST_NAME="com.walkthewing.wingwalk"
    NMH_HOST_PATH="${APP_BUNDLE}/Contents/MacOS/wingwalk-nmh"
    NMH_HOST_PATH_ESCAPED="$(json_escape "${NMH_HOST_PATH}")"
    NMH_JSON="$(cat <<JSON
{
  "name": "${NMH_HOST_NAME}",
  "description": "Wingwalk Local Companion Native Messaging Host",
  "path": "${NMH_HOST_PATH_ESCAPED}",
  "type": "stdio",
  "allowed_origins": [
    "chrome-extension://${NMH_EXTENSION_ID}/"
  ]
}
JSON
)"
    nmh_src="$TMP_DIR/$NMH_HOST_NAME.json"
    printf '%s\n' "$NMH_JSON" > "$nmh_src"
    chmod 644 "$nmh_src"
    plutil -lint "$nmh_src"
    install_nmh_dir() {
        local dir="$1"
        mkdir -p "$dir"
        REPLACEMENTS+=("$nmh_src" "$dir/$NMH_HOST_NAME.json")
    }

    # Always install for Google Chrome; also install for Chromium, Brave, and Arc if present.
    install_nmh_dir "${HOME}/Library/Application Support/Google/Chrome/NativeMessagingHosts"
    for browser_root in \
        "${HOME}/Library/Application Support/Chromium" \
        "${HOME}/Library/Application Support/BraveSoftware/Brave-Browser" \
        "${HOME}/Library/Application Support/Arc/User Data"
    do
        if [[ -d "${browser_root}" ]]; then
            install_nmh_dir "${browser_root}/NativeMessagingHosts"
        fi
    done
fi

swift scripts/macos-install.swift "${REPLACEMENTS[@]}" "$STAGE_APP" "$APP_BUNDLE"
echo "Installed ${APP_BUNDLE} successfully. Any previous app is at ${APP_BUNDLE}.prev."
