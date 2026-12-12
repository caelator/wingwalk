# macOS dependency notices

The installer runs [macos-notices.mjs](../macos-notices.mjs) before signing. It needs Node, SwiftPM, Cargo, and the matching rustc installation. Rustup ships the standard library copyright report and license files in the rustc component under `share/doc/rust`. No separate rust-docs component is required.

Generation uses the locked native Cargo graph. On a fresh machine Cargo can download locked sources for workspace metadata, including packages outside the binary graph. To prepare for offline packaging, run `cargo fetch --locked --target "$(rustc -vV | sed -n 's/^host: //p')"` first. Set `CARGO_NET_OFFLINE=true` for the offline run. Verify a staged or extracted bundle from the same revision and toolchain with the following command.

```sh
node scripts/macos-notices.mjs --check "$app/Contents/Resources/Notices"
```

The check uses frozen Cargo metadata and compares every file byte for byte. The reviewed digest covers the Cargo inventory and notice texts. When a dependency changes, review its source, declared license and any embedded assets. Review the generated differences before replacing the digest, and keep the three binary roots in sync with the build script.

## Supplemental sources

The script records pinned GitHub links next to the supplied texts. Most revisions match the crates’ published VCS metadata. The two wgpu revisions have identical license files. The wgpu-hal archive contains relative file references, so we include the actual upstream texts. The four epaint font notices come from the crate. Noto Emoji and Ubuntu Light also carry copyright lines in name table record 0 of the font files.

* [malloc_buf](https://github.com/SSheldon/malloc_buf/blob/d9a3e539642bd90e07df458d226b19cdfa606863/LICENSE) added its MIT file after the 0.0.6 release.
* [block 0.1.6](https://github.com/SSheldon/rust-block/blob/47178790cfc9d4a8b092051d8b413b78bd31254a/Cargo.toml) declares MIT and lists Steven Sheldon as author. The package has no separate copyright line. The notice includes that attribution and the [MIT terms](https://spdx.org/licenses/MIT.html) without assigning a year or ownership.
* [hexf-parse 0.2.1](https://github.com/lifthrasiir/hexf/blob/4225763d744183d720f575ae96d04161b4d08ea0/parse/Cargo.toml) declares [CC0 1.0](https://creativecommons.org/publicdomain/zero/1.0/legalcode.txt). The later upstream 0BSD license does not describe this locked release.
