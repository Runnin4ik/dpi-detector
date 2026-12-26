# CI and release

Reference for `.github/workflows/`. Everything needed for local work is in `AGENTS.md`;
this file is read when changing a dependency, an installer or the build matrix. The
workflow files are the source of truth — only what they do not make obvious is below.

## `check.yml` — on every push and PR

Exact commands (all `--locked`):

```
cargo build --workspace --locked
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy -p dpi-core --features live-network --all-targets --locked -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --locked --no-deps
```

The fourth command compiles and lints the `live-network` test without running it (the
feature is off in the regular build/test/clippy steps; `release.yml`'s `verify` job runs
the same step on the tagged commit).

| Job | What it checks beyond that |
| --- | --- |
| `check` (ubuntu) | installer smoke tests: `install.sh` under `dash` and under BusyBox against a local release fixture, comparing the published `SHA256SUMS.txt` line and the `--version` of the installed file; `shellcheck -s sh --severity=warning`; mirror-list parity between `install.sh` and `install.ps1` (a host added to one file and forgotten in the other is a source a whole platform cannot reach) |
| `windows` | the same build/test/clippy on `windows-2025`: `cfg(windows)` is dead on the Linux runner, so the Win32 console-mode probe, the keyboard layouts and the Windows adapters compile nowhere else; plus the `install.ps1` smoke test, which no other runner can run |
| `artifacts` | the `actions/upload-artifact` + `download-artifact` pair — they are bumped together, and a mismatch shows up only on a tag |
| `supply-chain` | `cargo deny` over `licences`/`sources`/`advisories`/`bans`, then `scripts/vendor-advisories.sh`, because a `[patch.crates-io]` path dependency has no `source` in the lock and the advisory check skips it — the vendored crates are asked about by the published names and versions of the sources they carry |

Every job sets `timeout-minutes`: a stalled `cross` pull or a hung installer MUST NOT hold
a runner for the six-hour default.

## `release.yml` — on a `v*` tag (and manually)

1. **`version`** — fails in seconds on what would otherwise fail the whole matrix: the tag
   MUST match both `workspace.package.version` and the `VERSION` constant in each
   installer. An installer one release behind downloads the previous tag — and its own
   check passes, because it compares the download against its own constant.
   A manual dispatch has no tag to check, so the job cuts one: `v<version>` at the commit
   the run was dispatched from, which is the commit `verify` tests and the matrix builds.
   It is idempotent — a re-run finds the tag it made and carries on — and a tag already
   pointing at another commit stops the run instead of publishing over it. Everything
   downstream reads the tag from this job's output, so both events release the same way.
2. **`verify`** — build, test, clippy with `-D warnings` (both the default feature set
   and `dpi-core --features live-network`), `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps`,
   `cargo deny`, and `scripts/vendor-advisories.sh` on the tagged commit, holding the same
   bar `check.yml` enforces on a push. It exists because a tag pushed on its own matches
   `branches: ['**']` nowhere: `check.yml` never runs for it, and without this job the
   matrix would build and publish a commit no CI had checked.
3. **`build`** — 11 targets: Windows (x86_64, win7), Linux musl (x86_64, arm64, armv7,
   mipsel, mips), macOS (intel, arm64), Android (arm64, armv7). Some rows build through
   `cross` in a container. Every row names its profile explicitly: `--profile
   release-router` for the three 32-bit router rows (`armv7`, `mipsel`, `mips`) and
   `--profile release` for the rest — no row builds `--release`. Three rows build on
   `nightly-2026-12-25` with `-Z build-std` (win7 and both MIPS — the flag is
   nightly-only, and `Cross.toml` pins glibc ≥ 2.31 `main` digests for all cross
   containers so Rust 1.101+ and this nightly run inside them; `+toolchain`
   overrides `rust-toolchain.toml`, so the rest of the matrix stays on 1.101.0). That
   date lives in four places — the win7 row's
   `cargo_args`, both MIPS rows' `cross_args`, and the
   `rustup toolchain install` step — move them together. Every built binary (except the
   two bionic Android rows, which have no runner sysroot) is smoke-tested by running it
   (`--version` and `--legend`); foreign musl architectures run under `qemu-user`. The linux-x86_64 row additionally runs its artifact under
   `qemu-x86_64 -cpu Nehalem`, `-cpu SandyBridge` and `-cpu Haswell`: those three are
   the ISA levels the row is sold for, and a leak from the C compiler's default — the
   CPU probe itself is C, so it must run on the oldest of them — or from a
   mis-dispatched `#[target_feature]` path SIGILLs there and nowhere else. The C floor
   is pinned in `.cargo/config.toml` (`CFLAGS_x86_64_unknown_linux_musl`), because
   rustc's target spec only pins the Rust half.
4. **Packing** — three rows are additionally compressed with UPX pinned to **4.2.4**: the
   5.x unpack stub needs `memfd_create`, i.e. Linux ≥ 3.17. Only router targets are packed
   (armv7, mipsel, mips); desktop builds are not — the gain there does not pay for the
   unpack delay on every start.
5. **`release`** — a draft first, then `gh release edit --draft=false`, so a run
   that fails in between leaves a draft rather than half a release. (`--latest` is
   deliberately not passed: the action sets `prerelease` from the tag — `v5.0.0-alpha.19`
   is one — and GitHub marks the latest *non*-prerelease as latest by itself, so forcing
   the flag would put a pre-release there.) Publishes
   `SHA256SUMS.txt` and counts its assets (11 plain + 3 packed), because
   `fail_on_unmatched_files` catches only a pattern that matches nothing at all.

Third-party actions (`softprops/action-gh-release`, `crazy-max/ghaction-upx`) are pinned
by commit: a tag can be moved, and one of them publishes the release from a job holding
`contents: write`. `actions/*` stay on their major tags — they come from the platform the
workflow runs on.

## Supply chain

- `cargo-deny` **0.20.2**, config `deny.toml`, four checks: `licenses` (the repository
  redistributes two patched forks, so a new licence carrying an obligation we cannot meet
  MUST fail here rather than in a release note), `sources` (crates.io only: a git
  dependency would make the six `cross` builds — arm64, armv7, mipsel, mips,
  android-arm64, android-armv7 — irreproducible), `advisories` (RustSec;
  `yanked = "deny"`, because a withdrawn release is not merely old), `bans`
  (`wildcards = "deny"`, with `allow-wildcard-paths` so the intra-workspace path
  dependencies stay legal; `multiple-versions = "warn"`, because several crates in the
  lock legitimately appear at multiple major versions through third-party edges, such as
  `windows-sys`). One exception is documented in the file itself (the
  `webpki-roots` data licence); the `advisories` ignore list is empty on purpose.
- `scripts/vendor-advisories.sh` asks the RustSec database about the vendored crates by
  the published names and versions of the sources they carry: a `[patch.crates-io]` path
  dependency has no `source` in the lock, so `cargo deny`'s `advisories` check skips it.
- `.github/dependabot.yml` moves GitHub Actions only: weekly, branch `rust`, limit 3 PRs,
  prefix `ci`.

## Nothing needs running by hand

Neither the installer smoke tests nor the vendored-crate advisory check is run manually
before a push. Four things actually fail CI: a new dependency, an installer edit, a broken
doc link (`cargo doc` with `-D warnings` is the only thing that reads intra-doc links at
all), and a vendored crate whose *published* version is affected by an advisory
(`scripts/vendor-advisories.sh` — the `cargo deny` step cannot see a path dependency).
