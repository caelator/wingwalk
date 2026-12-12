#!/usr/bin/env bash
# Exercise the transaction using disposable fixture directories, without signing or installing an app.
set -euo pipefail
cd "$(dirname "$0")/.."
base="$(mktemp -d "${TMPDIR:-/tmp}/ww-install-test.XXXXXX")"
trap 'rm -rf "$base"' EXIT
swiftc -D INSTALL_FIXTURE scripts/macos-install.swift -o "$base/transaction"
app="$base/Wingwalk.app"
host="$base/com.walkthewing.wingwalk.json"
mkdir "$app" "$app.prev" "$base/new-app"
printf 'current' > "$app/version"
printf 'older' > "$app.prev/version"
printf 'candidate' > "$base/new-app/version"
printf 'current' > "$base/wingwalk"
printf 'candidate' > "$base/cli"
printf 'candidate' > "$base/host"
args=(--install "$base" "$base/cli" "$base/wingwalk" "$base/host" "$host" "$base/new-app" "$app")
assert_restored() {
    [[ "$(<"$app/version")" == current && "$(<"$app.prev/version")" == older &&
       "$(<"$base/wingwalk")" == current && ! -e "$host" && ! -e "$base/.wingwalk-install.json" ]]
}
for point in Wingwalk.app.prev wingwalk com.walkthewing.wingwalk.json Wingwalk.app; do
    status=0
    STOP_AFTER="$point" "$base/transaction" "${args[@]}" || status=$?
    [[ "$status" -eq 70 && -d "$app" ]]
    "$base/transaction" --recover "$base"
    assert_restored
    status=0
    FAIL_AFTER="$point" "$base/transaction" "${args[@]}" || status=$?
    [[ "$status" -eq 1 ]]
    assert_restored
done
"$base/transaction" "${args[@]}"
[[ "$(<"$app/version")" == candidate && "$(<"$app.prev/version")" == current &&
   "$(<"$base/wingwalk")" == candidate && "$(<"$host")" == candidate ]]
version="$(node -p "require('./web/package.json').version")"
node scripts/check-macos-assets.mjs web/dist "$version" > "$base/manifest.json"
cp -R web/dist "$base/dist"
if node scripts/check-macos-assets.mjs "$base/dist" 0.0.0 >/dev/null 2>&1; then exit 1; fi
rm "$base/dist/widget/frame.js"
if node scripts/check-macos-assets.mjs "$base/dist" "$version" >/dev/null 2>&1; then exit 1; fi
echo "Passed macOS install transaction and asset checks."
