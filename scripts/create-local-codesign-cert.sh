#!/usr/bin/env bash
set -euo pipefail

# create-local-codesign-cert.sh
#
# Creates a local self-signed macOS Code Signing identity ("Wingwalk Local Dev") in the
# user's login keychain so OSS contributors keep stable macOS TCC permissions
# (Screen Recording, Microphone, Speech Recognition, Automation) across rebuilds without
# requiring a paid Apple Developer ID certificate.
#
# USAGE:
#   ./scripts/create-local-codesign-cert.sh
#   WINGWALK_CODESIGN_IDENTITY="Wingwalk Local Dev" ./scripts/install-macos-app.sh
#
# ENVIRONMENT OVERRIDES:
#   CERT_NAME       Common Name of the local signing identity (default: "Wingwalk Local Dev")
#   CERT_DAYS       Certificate validity in days (default: 3650)
#   KEYCHAIN_PATH   Target keychain (default: "$HOME/Library/Keychains/login.keychain-db")

CERT_NAME="${CERT_NAME:-Wingwalk Local Dev}"
CERT_DAYS="${CERT_DAYS:-3650}"
KEYCHAIN_PATH="${KEYCHAIN_PATH:-${HOME}/Library/Keychains/login.keychain-db}"

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "error: create-local-codesign-cert.sh is for macOS only." >&2
    exit 1
fi

for tool in openssl security; do
    if ! command -v "${tool}" >/dev/null 2>&1; then
        echo "error: required tool '${tool}' not found in PATH." >&2
        exit 1
    fi
done

if security find-identity -v -p codesigning "${KEYCHAIN_PATH}" 2>/dev/null | grep -Fq "\"${CERT_NAME}\""; then
    echo "Local code-signing identity \"${CERT_NAME}\" already exists in ${KEYCHAIN_PATH}."
    echo "Use it with:"
    echo "  WINGWALK_CODESIGN_IDENTITY=\"${CERT_NAME}\" ./scripts/install-macos-app.sh"
    exit 0
fi

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/wingwalk-codesign.XXXXXX")"
chmod 700 "${TMP_DIR}"
cleanup() {
    rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

OPENSSL_CFG="${TMP_DIR}/codesign.cnf"
KEY_FILE="${TMP_DIR}/key.pem"
CERT_FILE="${TMP_DIR}/cert.pem"
P12_FILE="${TMP_DIR}/identity.p12"
P12_PASS="$(openssl rand -hex 24)"

cat > "${OPENSSL_CFG}" <<EOF
[ req ]
default_bits       = 2048
distinguished_name = req_distinguished_name
x509_extensions    = v3_codesign
prompt             = no

[ req_distinguished_name ]
CN = ${CERT_NAME}

[ v3_codesign ]
basicConstraints       = critical,CA:FALSE
keyUsage               = critical,digitalSignature
extendedKeyUsage       = critical,codeSigning
subjectKeyIdentifier   = hash
EOF

echo "Generating local self-signed Code Signing certificate \"${CERT_NAME}\" (${CERT_DAYS} days)..."
openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "${KEY_FILE}" \
    -out "${CERT_FILE}" \
    -days "${CERT_DAYS}" \
    -config "${OPENSSL_CFG}" >/dev/null 2>&1

# Export PKCS#12 using macOS-compatible legacy/standard cipher flags.
if openssl pkcs12 -help 2>&1 | grep -Fq -- "-legacy"; then
    openssl pkcs12 -export -legacy \
        -inkey "${KEY_FILE}" \
        -in "${CERT_FILE}" \
        -out "${P12_FILE}" \
        -passout "pass:${P12_PASS}" >/dev/null 2>&1
else
    openssl pkcs12 -export \
        -inkey "${KEY_FILE}" \
        -in "${CERT_FILE}" \
        -out "${P12_FILE}" \
        -passout "pass:${P12_PASS}" >/dev/null 2>&1
fi

echo "Importing \"${CERT_NAME}\" into ${KEYCHAIN_PATH}..."
security import "${P12_FILE}" \
    -k "${KEYCHAIN_PATH}" \
    -P "${P12_PASS}" \
    -T /usr/bin/codesign \
    -T /usr/bin/security >/dev/null

echo "Marking \"${CERT_NAME}\" trusted for Code Signing (macOS may prompt for your login password)..."
if ! security add-trusted-cert -p codeSign -k "${KEYCHAIN_PATH}" "${CERT_FILE}"; then
    echo "warning: automatic trust update was canceled or failed." >&2
    echo "Open Keychain Access -> login -> Certificates -> double-click \"${CERT_NAME}\" -> Trust -> Code Signing -> Always Trust." >&2
fi

echo ""
echo "Verified code-signing identities:"
security find-identity -v -p codesigning "${KEYCHAIN_PATH}" | grep -F "\"${CERT_NAME}\"" || true
echo ""
echo "Done. Build & sign Wingwalk with stable TCC identity:"
echo "  WINGWALK_CODESIGN_IDENTITY=\"${CERT_NAME}\" ./scripts/install-macos-app.sh"
