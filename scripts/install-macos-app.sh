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
  -h, --help                    Show this help message and exit.

ENVIRONMENT:
  WINGWALK_APP_DIR              Target Applications dir (default: "$HOME/Applications")
  WINGWALK_CODESIGN_IDENTITY    Signing identity (auto-detects "Wingwalk Local Dev",
                                else falls back to ad-hoc "-" with TCC reset warning)
  CARGO_TARGET_DIR              Shared Cargo target directory (default: "<repo>/target")
EOF
}

NMH_EXTENSION_ID=""
while [[ $# -gt 0 ]]; do
    case "$1" in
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
APP_BUNDLE="${APP_BASE_DIR}/Wingwalk.app"
TARGET_DIR="${CARGO_TARGET_DIR:-${ROOT_DIR}/target}"

cd "${ROOT_DIR}"

WEB_DIST_NEEDS_BUILD=0
if [[ ! -f "${ROOT_DIR}/web/dist/studio-ui/index.html" ]] \
    || [[ ! -f "${ROOT_DIR}/web/dist/auth-page/index.html" ]] \
    || [[ ! -f "${ROOT_DIR}/web/dist/extension/manifest.json" ]]; then
    WEB_DIST_NEEDS_BUILD=1
elif [[ -d "${ROOT_DIR}/web/apps" ]] \
    && [[ -n "$(find "${ROOT_DIR}/web/apps" "${ROOT_DIR}/web/packages" "${ROOT_DIR}/web/scripts" \
        -type f -newer "${ROOT_DIR}/web/dist/studio-ui/index.html" -print -quit 2>/dev/null)" ]]; then
    WEB_DIST_NEEDS_BUILD=1
fi

if [[ "${WEB_DIST_NEEDS_BUILD}" -eq 1 ]]; then
    if [[ -d "${ROOT_DIR}/web/node_modules" ]] && command -v npm >/dev/null 2>&1; then
        echo "Building Wingwalk web bundles (studio-ui, auth-page, extension)..."
        (cd "${ROOT_DIR}/web" && npm run build)
    else
        echo "error: web/dist/{studio-ui,auth-page,extension} missing or stale and web/node_modules/npm unavailable." >&2
        echo "hint: run '(cd web && npm install && npm run build)' first." >&2
        exit 1
    fi
fi

for required_asset in \
    "${ROOT_DIR}/web/dist/studio-ui/index.html" \
    "${ROOT_DIR}/web/dist/auth-page/index.html" \
    "${ROOT_DIR}/web/dist/extension/manifest.json"
do
    if [[ ! -f "${required_asset}" ]]; then
        echo "error: required web bundle missing after build: ${required_asset}" >&2
        exit 1
    fi
done

echo "Building release Wingwalk binaries (wingwalk-app, wingwalk, wingwalk-nmh)..."
CARGO_TARGET_DIR="${TARGET_DIR}" cargo build --release -p wingwalk-app -p wingwalk-cli -p wingwalk-nmh --bins

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/wingwalk-app-pkg.XXXXXX")"
chmod 700 "${TMP_DIR}"
cleanup() {
    rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

ICON_SRC=""
for candidate in \
    "${ROOT_DIR}/web/dist/extension/icons/icon-128.png" \
    "${ROOT_DIR}/web/apps/extension/icons/icon-128.png"
do
    if [[ -f "${candidate}" ]]; then
        ICON_SRC="${candidate}"
        break
    fi
done

ICONSET_DIR="${TMP_DIR}/AppIcon.iconset"
if [[ -n "${ICON_SRC}" ]] && command -v sips >/dev/null 2>&1 && command -v iconutil >/dev/null 2>&1; then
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
if [[ -f "${ROOT_DIR}/swift/WingwalkHelper/Package.swift" ]] && command -v swift >/dev/null 2>&1; then
    echo "Building native SwiftPM WingwalkHelper (Menu Bar, SCStream, WKWebView, VideoToolbox, On-Device STT, Process-Group)..."
    swift build -c release --package-path "${ROOT_DIR}/swift/WingwalkHelper"
    HELPER_BIN="${ROOT_DIR}/swift/WingwalkHelper/.build/release/wingwalk-helper"
    if [[ ! -f "${HELPER_BIN}" ]]; then
        HELPER_BIN="$(swift build -c release --package-path "${ROOT_DIR}/swift/WingwalkHelper" --show-bin-path)/wingwalk-helper"
    fi
    cp "${HELPER_BIN}" "${HELPER_DST}"
    chmod 755 "${HELPER_DST}"
else
    echo "warning: swift/WingwalkHelper or swift toolchain not found; skipping native helper build." >&2
fi

if [[ -d "${ICONSET_DIR}" ]]; then
    iconutil -c icns "${ICONSET_DIR}" -o "${STAGE_APP}/Contents/Resources/AppIcon.icns"
fi

cp -R "${ROOT_DIR}/web/dist/studio-ui" "${STAGE_APP}/Contents/Resources/studio-ui"
cp -R "${ROOT_DIR}/web/dist/auth-page" "${STAGE_APP}/Contents/Resources/auth-page"
cp -R "${ROOT_DIR}/web/dist/extension" "${STAGE_APP}/Contents/Resources/extension"

printf 'APPL????' > "${STAGE_APP}/Contents/PkgInfo"

cat > "${STAGE_APP}/Contents/Info.plist" <<'PLIST'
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
    <string>0.2.0</string>
    <key>CFBundleVersion</key>
    <string>2</string>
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

# Resolve code-signing identity: explicit env -> "Wingwalk Local Dev" -> ad-hoc fallback with warning.
SIGN_IDENTITY=""
if [[ -n "${WINGWALK_CODESIGN_IDENTITY:-}" ]]; then
    SIGN_IDENTITY="${WINGWALK_CODESIGN_IDENTITY}"
elif command -v security >/dev/null 2>&1 \
    && security find-identity -v -p codesigning 2>/dev/null | grep -Fq '"Wingwalk Local Dev"'; then
    SIGN_IDENTITY="Wingwalk Local Dev"
else
    SIGN_IDENTITY="-"
    echo "warning: using ad-hoc signature ('-'); macOS TCC permissions may reset on rebuild." >&2
    echo "hint: run ./scripts/create-local-codesign-cert.sh once to create a stable 'Wingwalk Local Dev' identity." >&2
fi

echo "Inside-out code signing with identity '${SIGN_IDENTITY}'..."
if [[ -f "${HELPER_DST}" ]]; then
    codesign --force --sign "${SIGN_IDENTITY}" "${HELPER_DST}"
fi
codesign --force --sign "${SIGN_IDENTITY}" "${NMH_DST}"
codesign --force --sign "${SIGN_IDENTITY}" "${CLI_DST}"
codesign --force --sign "${SIGN_IDENTITY}" "${STAGE_APP}"

mkdir -p "${APP_BASE_DIR}"
rm -rf "${APP_BUNDLE}"
mv "${STAGE_APP}" "${APP_BUNDLE}"

if [[ -d "${HOME}/.cargo/bin" ]]; then
    for bin in wingwalk wingwalk-app wingwalk-nmh; do
        cp "${TARGET_DIR}/release/${bin}" "${HOME}/.cargo/bin/.${bin}.new"
        chmod 755 "${HOME}/.cargo/bin/.${bin}.new"
        mv -f "${HOME}/.cargo/bin/.${bin}.new" "${HOME}/.cargo/bin/${bin}"
        echo "Updated binary at ${HOME}/.cargo/bin/${bin}"
    done
fi

if [[ -n "${NMH_EXTENSION_ID}" ]]; then
    NMH_HOST_NAME="com.walkthewing.wingwalk"
    NMH_HOST_PATH="${APP_BUNDLE}/Contents/MacOS/wingwalk-nmh"
    NMH_JSON="$(cat <<JSON
{
  "name": "${NMH_HOST_NAME}",
  "description": "Wingwalk Local Companion Native Messaging Host",
  "path": "${NMH_HOST_PATH}",
  "type": "stdio",
  "allowed_origins": [
    "chrome-extension://${NMH_EXTENSION_ID}/"
  ]
}
JSON
)"
    install_nmh_dir() {
        local dir="$1"
        mkdir -p "${dir}"
        printf '%s\n' "${NMH_JSON}" > "${dir}/${NMH_HOST_NAME}.json"
        chmod 644 "${dir}/${NMH_HOST_NAME}.json"
        echo "Installed Native Messaging Host manifest -> ${dir}/${NMH_HOST_NAME}.json"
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

echo "Installed ${APP_BUNDLE} successfully."
