# Binary Size Optimization

This document records the architectural decisions and compilation profiles applied to minimize the size of the `dpi-detector` executable on desktop and embedded platforms (Windows, Linux x86_64, ARM, MIPS / OpenWrt / Keenetic).

Size is a measured goal, not a budget: the desktop `release` profile trades some of it for speed, the router rows keep the size-first one, and every figure below is a measurement rather than a target.

---

## 1. Summary Results (Windows x86_64)

| Metric | Before optimization | After optimization | Difference |
|---|---|---|---|
| **Total `.exe` file size** | **4 662 784 bytes (4.45 MB)** | **3 333 632 bytes (3.17 MB)** | **-1 329 152 bytes (-28.5%)** |
| **Code section `.text`** | 2 772 480 bytes | 2 248 192 bytes | **-524 288 bytes (-18.9%)** |
| **Data section `.rdata`** | 861 184 bytes | 798 208 bytes | **-62 976 bytes (-7.3%)** |
| **Resource section `.rsrc` (icon)** | 944 128 bytes | 198 144 bytes | **-745 984 bytes (-79.0%)** |

---

## 2. Applied Measures

### 2.1. Windows Resource Optimization (`crates/dpi-detector/assets/icon.ico`)
* **Problem:** The `.ico` file contained an uncompressed 256x256 BMP (270 KB) and a 512x512 frame (531 KB) that is not used by the Windows Shell. The icon occupied 920 KB (20% of the entire binary).
* **Solution:** The file was rebuilt with the standard matrix of crisp resolutions: `16x16, 24x24, 32x32, 48x48, 64x64, 128x128, 256x256` with PNG compression.
* **Result:** The `.ico` size was reduced from 920 KB to 191 KB; the savings in the `.rsrc` section amounted to **~746 KB**.

### 2.2. Compiler Profile: `opt-level = "z"` on the router rows
* **File:** `Cargo.toml`
* **Setting:** the three 32-bit router rows build `release-router`; the desktop `release`
  profile no longer uses these knobs (see the last bullet).
  ```toml
  [profile.release-router]
  inherits = "release"
  opt-level = "z"
  lto = true
  codegen-units = 1
  ```
  (`panic = "abort"` and `strip = true` are inherited from `[profile.release]`.)
* **Mechanics:** The `"z"` mode makes LLVM aggressively cut code bloat (loop unrolling, vectorization, excessive function inlining), targeting the minimum instruction weight.
* **Result:** Compression of the machine code section `.text` by **~500 KB**.
* **Rejected:** `opt-level = "s"` — the previous variant, superseded by `"z"` on the router rows; `"z"` is what they build, do not revert.
* **The desktop profile trades size for speed, and that is deliberate.** `[profile.release]` is `opt-level = 3` with thin LTO and `codegen-units = 16`: measured on the same tree, the desktop artifact is 6 955 520 B under it against 4 400 640 B under `-Oz` + fat LTO with the same provider, and it is the fastest profile both to build and to run (docs/PROFILES_AND_PROVIDER.md §6). Size is a measured goal here, not a rule.
* **The speed side of this knob is measured elsewhere.** `-Oz` is the right setting wherever size and resident memory are the constraint, and it is what the router rows keep — but it is the slow end of that trade. Under the `ring` provider the profile change is small on a single handshake (0.427 ms under `-Oz` + fat LTO against 0.399 ms under O3 + thin LTO) while the artifact grows as above; the ×8.3 handshake win this knob used to be worth belonged to the pure-Rust crypto crates, which the C provider replaced. `ring`'s own C code is built size-optimized under `-Oz` too (Cargo's `OPT_LEVEL` reaches `cc`), which is why the router rows pin `[profile.release-router.package.ring] opt-level = 3`. The per-platform profile settings, the measurements and the provider decision are in `docs/PROFILES_AND_PROVIDER.md`.
* **Re-checked on the target, and it stands.** All three settings were built for
  `mipsel-unknown-linux-musl` and run on the router (MT7621, four hardware
  threads), two passes each, interleaved, resident memory sampled from
  `/proc/<pid>/status` and processor time from `/proc/<pid>/stat`:

| `opt-level` | file | peak RSS: test 0 / 2 / 1 | processor time: test 0 / 1 |
| --- | --- | --- | --- |
| `"z"` (router rows) | 5.37 MB | 7120 / 8344 / 8244 kB | 2.7–3.8 s / 36.0 s |
| `"s"` | 5.81 MB | 7384 / 8816 / 8876 kB | 2.4–3.0 s / 31.2 s |
| `3` | 7.64 MB | 8672 / 10020 / 10208 kB | 1.7–2.7 s / 27.6 s |

* The two axes point opposite ways, and the exchange is close to one for one.
  Peak-RSS deltas against file deltas: `"z"` → `"s"` is +264/+472/+632 kB for
  +0.44 MB of file (mean 1.04), `"s"` → `3` is +1288/+1204/+1332 kB for +1.83 MB
  (mean 0.70) — so 0.6–1.4 MB of resident memory per MB of code, test by test.
  §2.6's flag lands in the same band (0.35 MB of file, ~0.34 MB of steady RSS).
  The tool is a diagnostic on a router that is routing at the same time, and the
  constraint recorded in §3.2 is memory, so `"z"` is the right end of that trade.
  Re-open this only if the router-side goal changes from memory to time.
* The RSS tracks the file because the ELF is demand-paged (§3.1): what becomes
  resident is the pages the run touches, and a larger file leaves more of them
  touched. That is also why the file-size knobs below are memory knobs.

### 2.3. Eliminating Duplicate Dependencies in `Cargo.lock`
* **`crossterm`:** Updated to `0.29` in the root `Cargo.toml`. Double compilation of versions `0.28.1` (from `dpi-detector`) and `0.29.0` (from `comfy-table`) has been eliminated.
* **`webpki-roots`:** Switched to version `1.0`. The `0.26.11` shim dependency has been eliminated.
* **Result:** Reduced volume of duplicated code, faster build times.

### 2.4. Minimizing CLI Parser Features (`clap`)
* **File:** `Cargo.toml`
* **Before:** `clap = { version = "4.5", features = ["derive", "cargo"] }`
* **After:** `clap = { version = "4.5", default-features = false, features = ["std", "derive", "help", "usage"] }`
* **Mechanics:** Disabled the heavy fuzzy typo-search algorithms (Levenshtein distance tables in `suggestions`), contextual error formatting and versioning macros.
* **Result:** Savings of **~35 KB** in `clap_builder` machine code.

### 2.5. Runtime: two workers on a router, one per core elsewhere

* **Files:** `crates/dpi-detector/src/main.rs` (the policy), `crates/dpi-detector/build.rs` (which target is a router — `cargo:rustc-cfg=dpi_router` for the four router triples, so a hand-built router binary gets it too), `.github/workflows/release.yml` (the rows that build them)
* **History:** `rt-multi-thread` was replaced with `current_thread`
  (`features = ["rt"]`) on the argument that one thread is what the 1–2 core
  routers this targets can afford: it cuts **~50–120 KB** of machine code, and it
  was believed to cut RSS by not allocating a stack per thread.
* **Measured on the target** — MT7621, four hardware threads, musl; tests 1 and 6,
  two passes each, interleaved. Each cell is CPU time / wall, in seconds:

| workers | test 1 | test 6 | peak load | peak RSS |
| --- | --- | --- | --- | --- |
| 1 (`current_thread`) | 34.6/40.6, 33.3/45.6 | 18.9/21.9, 17.8/20.9 | ~1 core | 7.8–9.1 MB |
| 2 | 38.8/32.6, 36.6/24.2 | 20.4/13.8, 19.2/12.7 | ~2 cores | 8.2–8.5 MB |
| 4 | 44.5/23.6, 47.7/25.4 | 27.6/13.2, 25.1/13.2 | ~3.9 cores | 8.0–8.3 MB |

* **Result:** two workers take the whole gain on test 6 and most of it on test 1,
  for +3–8% processor time. Four take nothing further (test 6: 13.2 s either way)
  and cost +33–45% plus a peak of ~3.9 cores against ~2 — the half of a router
  that has to keep routing and serving Wi-Fi.
* The RSS claim above is **not** supported: the thread stacks are virtual, and
  resident memory measured the same at one, two and four workers.
* **Choice:** the count is a build decision, not a constant
  (`crates/dpi-detector/src/main.rs::worker_threads`). On the router targets —
  the triples `build.rs` marks with `--cfg dpi_router`: musl on mips, mips64, arm
  or aarch64 — it is
  `min(2, available_parallelism())`: derived, so the one-core routers this section
  was about keep one worker and their measured behaviour is unchanged, which a
  fixed `worker_threads = 2` would not give (the attribute takes a constant and
  would put two workers on a single core). Everywhere else the builder is left at
  tokio's default, one worker per core.
* **Why the router is capped and a desktop is not.** A desktop is not the machine
  above. Measured on a 12-thread box (Windows, `--release`, test 1, three passes,
  interleaved, `DPI_WORKERS` 1 / 2 / 12): wall 15.2, 14.7, 14.5 s at one worker
  against 14.8, 14.9, 14.6 s at twelve, processor time 0.5–1.1 s either way — the
  same code there is network-bound, so more workers buy nothing. They are not
  free: the peak working set was 15.7–16.0 MB at one and two workers against
  17.3–17.5 MB at twelve, ~150 KB per thread, consistently across all three
  passes. Two is what a fast machine needs; twelve is what it can afford.
* `DPI_WORKERS=<n>` overrides both rules, and is the only override: a value that
  cannot be a worker count is ignored rather than fatal, and the value is capped
  at four per core — this runs before the panic hook exists, so a large one would
  otherwise abort inside tokio's `build()` with nothing of ours on screen. On a
  router `TOKIO_WORKER_THREADS` is deliberately ignored, for the same reason: that
  variable is read by tokio only when the builder says nothing, and it checks the
  value for nothing but `> 0`. A desktop still gets tokio's own reading of it,
  because the router branch is the one that returns a count.

### 2.6. Cutting Stack Unwind Tables on Linux (`-C force-unwind-tables=no`)
* **File:** `.github/workflows/release.yml` — the `Build with cross` step, whose `RUSTFLAGS` is `--cfg rustix_use_libc -C force-unwind-tables=no ${{ matrix.rustflags }}`. Every `use_cross` row gets it, the four router rows and the two Android ones alike, and `Cross.toml` passes `RUSTFLAGS` into the container. It came in with 2597cc2 and is in the released tag; the x86_64-musl row sets the same flag by itself, because that row does not go through `cross`.
* **Mechanics:** With `panic = "abort"` the stack unwind tables (`.eh_frame` and `.eh_frame_hdr`) are never used while the program runs, so the flag stops codegen from emitting them. Since 1.92 that is the *only* thing that stops it: codegen now emits them under `panic = "abort"` on Linux by default, so the flag is load-bearing rather than belt-and-braces. The pinned toolchain (1.101.0; measured on 1.99.0) is past 1.92, so every row that passes it is on the new default, and the −352 KB below was measured there.
* **What it is worth:** measured on the target for `mipsel-unknown-linux-musl` as a local A/B — one tree, built and run with and without the flag, three interleaved passes: the file drops from 5 370 720 to 5 018 392 bytes (**−352 KB**), and the resident memory with it — steady RSS −216, −408 and −388 KB, peak RSS −180, −456 and −696 KB. Processor time unchanged, as it must be for tables that are never executed. No shipped row changed here; the measurement is what the flag is worth.
* The Windows and macOS rows do not set it, and nothing measured says they should: their tables are the platform's own (SEH on MSVC), produced from the target's CFI rather than by this flag.

### 2.7. Keeping the `config.yml` Format (YAML)
* The YAML format was deliberately kept for user convenience: comment support (`#`), no strict restrictions on trailing commas, as well as 100% compatibility with already existing configuration files.

### 2.8. What the Router's Resident Memory Is Made Of

Measured on the target (MT7621, musl, `--release`). §2.5's two guesses about where the RSS goes — a stack per thread, a worker per core — were both wrong, and this is what replaced them.

* **The code mapping is 5096 kB on every test; the RSS is 6.4–9.4 MB.** Peak / steady RSS and processor time per test: 0 — 7308/6632 kB, 3.4 s; 2 — 8628/6812 kB, 5.9 s; 4 — 9368/6652 kB, 11.7 s; 1 — 8264/7704 kB, 35.3 s. These are one run of the shipping build; §2.2's `"z"` row is another on the same box, and the shared tests differ by up to 3.4% (+188/+284/+20 kB) — the spread to expect from a single sample.
* **The resident memory tracks the file, close to one for one.** §2.2's matrix moves the file by 0.44 MB and the peak RSS by 0.26–0.63 MB (`"z"` → `"s"`, mean 0.46), then by 1.83 MB and 1.20–1.33 MB (`"s"` → `3`, mean 1.28). §2.6's flag moves the file by 0.35 MB and the steady RSS by ~0.34 MB. The file is the lever, the profile and the linker flags are its two knobs, and both now sit at their memory-best setting.
* **Threads are not the lever.** tokio's default stack is 2 MiB per thread and test 2 runs 38 of them, so `thread_stack_size(128 * 1024)` was measured: 8364 vs 8388 kB (test 2), 8020 vs 7980 kB (test 1) — inside the noise. On musl the stacks are mapped lazily and only a shallow frame is ever touched. The setting is not in the tree.
* **The split is readable after all, from `/proc/<pid>/status`.** `smaps` does not exist on this kernel (`CONFIG_PROC_PAGE_MONITOR=n`), but `RssAnon`/`RssFile`/`RssShmem` do. Test 1, binary on ext4: `VmRSS` 7284 kB = `RssAnon` 1588 + `RssFile` 5696 + `RssShmem` 0. So the resident memory is the code, and nearly all of it: 5696 kB of file-backed pages against a 5096 kB `VmExe` mapping — a run executes essentially every page of the binary, and nothing evicts it while the run is on.
* **The same binary on tmpfs shows the same pages under another name.** Run from `/tmp` (tmpfs on this router): `RssShmem` 4776 + `RssFile` 796, the same ~5.6 MB counted as shared memory. That matters, because tmpfs pages cannot be reclaimed at all: a binary placed in `/tmp` costs its own size in RAM twice, once as the file and once as the process's resident pages. The installer puts it in `/opt/bin`, which is ext4.
* **What that does and does not mean.** File-backed pages are clean, so under memory pressure the kernel drops them and re-faults them from flash — the code is elastic memory, and the file size is the cheap kind of it. `echo 3 > /proc/sys/vm/drop_caches` does *not* demonstrate that on a running process, because `invalidate_mapping_pages` skips pages that are still mapped: the eviction is the kernel's documented behaviour here, not something this measurement showed. What cannot be reclaimed without swap is the anonymous part, 1.3–1.6 MB per run, and that is where an OOM kill would come from.
* **`VmData` is virtual, not resident:** 19–79 MB per test, and reading it as memory use would overstate the tool by an order of magnitude. `VmExe` is likewise the size of the mapping, not what is resident.
* **The code is diffuse: no single big win is left.** `cargo bloat` on the release build — `.text` is 2.7 MiB of the 4.0 MiB file, and the largest crates are `std` 528 KiB, `dpi_detector` 411 KiB, `dpi_core` 241 KiB, `rustls` 198 KiB, `tokio` 179 KiB, `h2` 173 KiB, then 125 crates at 93 KiB and below. The largest single function is `runner::run_test_suite`'s future at 124 KiB, followed by `run`'s at 103 KiB — the two async state machines, whose size is the sum of every branch they await. Cutting the resident memory further means removing features, not codegen settings; the YAML config (98 KiB in that measurement with libyaml; since moved to pure-Rust `serde-saphyr`) and the HTTP/2 + HTTP/1.1 stack (256 KiB in that measurement; `h2` since moved to `http2` in §2.10) are both deliberate (§2.7, §3.3).

### 2.9. The Clock in the Report File Name (`time`)

* **Files:** `Cargo.toml` (`[workspace.dependencies]`), `crates/dpi-detector/Cargo.toml`, `crates/dpi-detector/src/tui/screens/post_run.rs`
* **What it buys:** the report the binary writes for itself — the post-run `S` export, when no `-o` path was given — is named `dpi_detector_results-20260925-020115.txt`, so a second export is a second file instead of the first one overwritten. The offset has to come from the OS: a fixed one is wrong across a DST change, and this is the only clock in the tree that has to agree with the one on the desk.
* **`time`, not `chrono`:** chrono's `clock` feature pulls `iana-time-zone`, which pulls `iana-time-zone-haiku` and through it `cc` — a C compiler in the dependency graph, for a target this project never builds. `cc` is in the graph now anyway (the `ring` provider builds C), but a dependency that reaches for it on a platform nobody here can test is a build script and a target-specific failure mode for no gain, so the clock moved to `time`, which reads the offset through `libc::localtime_r` on unix and a hand-declared `SystemTimeToTzSpecificLocalTime` on Windows — no build script, no C, and the same six fields. A machine that cannot name its offset (a stripped router image with no `/etc/localtime`) falls back to UTC rather than to a name without a stamp.
* **Features:** `default-features = false, features = ["std", "local-offset"]`. `formatting`, `serde` and `macros` stay off: the stamp is six integer fields read off `OffsetDateTime::now_local()`, and the formatting machinery with its tables is what a default build would have carried.
* **Measured (`release-local`, x86_64-pc-windows-msvc, one tree, A/B):** 5 963 776 bytes with `time` against 5 986 304 bytes with `chrono` in the same tree — 22 528 bytes smaller, and the dependency is the only difference between the two builds. The numbers this entry was written with (6 233 600 against 6 242 304, the clock against a stubbed `default_report_name()`) are superseded by these; §2.10's "after" number is the same tree as the 5 986 304 here.
* **Rejected:** a hand-rolled `GetLocalTime`/`localtime_r`, i.e. two new platform blocks of `unsafe`, which would stop `src/tui/backend.rs` being the crate's only FFI module (both the lint posture in `Cargo.toml` and that module's own comment name it as the one) — more code, two platforms, the same information. Rejected too: a UTC stamp, which reads at an offset from the wall clock of the machine the report is opened on. Rejected as well: keeping `chrono` and accepting its `cc` edge, because that build script exists for a target this tree never ships — an untestable failure mode and a second way to reach `cc`, for no gain.

### 2.10. The HTTP/2 Client Is a Crate, Not a Fork (`http2`)

* **Files:** `Cargo.toml` (`[workspace.dependencies]`, `[patch.crates-io]`, `exclude`), `crates/dpi-core/Cargo.toml`, `crates/dpi-core/src/net/http.rs`, `crates/dpi-core/src/net/fingerprint/h2.rs`, `crates/dpi-core/src/dns/doh.rs`, `vendor/h2/` (removed)
* **What it buys:** the `h2` fork is gone — its source, its `README-PATCH.md`, its `PATCH.diff` and its `[patch.crates-io]` entry. The three knobs it was patched for (the request's pseudo-header order, the `SETTINGS` order, the stream's priority) are published API of `http2`, h2's own source forked by a maintainer who needed exactly them: the same client, no patch to re-apply. hyper is left `http1`-only and stops compiling its own h2 client, which is what leaves its patch with one hunk (`ext::HeaderCaseMap`, for the request's header casing).
* **Measured (`release-local`, x86_64-pc-windows-msvc, one tree, A/B):** 5 986 304 bytes against 6 235 648 bytes with the fork and hyper's h2 client in the tree — **249 344 bytes smaller** (243.5 KiB, 4.0% of the file). Same tree, same profile, same target, one difference: the client. The wire is pinned by `net/http.rs::the_h2_wire_is_what_the_profiles_pin` (the preface and the request's `HEADERS` frame as bytes, four profiles), so the bytes a probe sends are unchanged — the size is not bought from the emulation.

### 2.11. The Dev Profile: Line Tables, and Which Knobs Do Not Help

* **Setting:** `[profile.dev] debug = 1` — line tables for our own crates;
  dependencies stay without debuginfo at all (`[profile.dev.package."*"]`).
* **Measured** (12 threads, `x86_64-pc-windows-msvc`, each variant warmed up, the
  same three edits per variant: `dpi-core/src/lib.rs` → build,
  `dpi-detector/src/main.rs` → build, `dpi-core/src/lib.rs` → `cargo test`):

| `[profile.dev]` | `dpi_core` rlibs | `.pdb` | core → build | binary → build | core → test |
| --- | --- | --- | --- | --- | --- |
| `debug = 2` (full) | 617 MiB | 76.6 MB | 6.0 s | 3.0 s | 11.8 s |
| `debug = 1` (`line-tables-only`) | 140 MiB | 39.7 MB | 3.6 s | 2.1 s | 9.7 s |
| `debug = 0` | 108 MiB | not measured | 4.1 s | 2.1 s | 9.6 s |

* **Result:** the core edit→build loop is 40 % shorter, our crates' rlibs are
  4.4× smaller and `target/debug` falls from 4.0 GiB to 1.8 GiB, while a backtrace
  still names the function and the line — the panic in
  `examples/tls_fingerprint.rs:278` prints
  `tls_fingerprint::main::async_block$0::closure$3 at ./crates/dpi-core/examples/tls_fingerprint.rs:278`.
  `debug = 0` is no faster and loses `file:line`, so it is not used; a debugger
  session that needs locals gets full tables back with
  `CARGO_PROFILE_DEV_DEBUG=2 cargo build`.
* **The other dev knobs were measured, and the defaults win.** `codegen-units`
  16 and 64 are worse than the default 256 (binary rebuild 2.9 s / 3.0 s against
  2.1 s, `cargo test` 10.0 s / 10.2 s against 9.7 s). `incremental = false` costs
  3.4× on the core rebuild (13.6 s) and 2.2× on `cargo test` (20.8 s).
  `debug-assertions = false` with `overflow-checks = false` buys nothing
  (4.6 / 2.7 / 10.1 s against 4.1 / 2.1 / 9.7 s) and would weaken the tests that
  rely on those checks. `opt-level = 1` is mixed at best (5.0 / 1.8 / 8.9 s) in a
  profile AGENTS.md already marks as unfit for timing runs.
  `split-debuginfo = "unpacked"` changes nothing on MSVC — the default already
  writes the `.pdb` separately.

### 2.12. Router Builds: `std` from Source, the Panic Strategy, Jump Tables

* **File:** `Cargo.toml` (`[profile.release-router]`), `.github/workflows/release.yml` (the three router rows), `Cross.toml`.
* **How it was measured:** one target at a time (`armv7-unknown-linux-musleabihf`, `mipsel-unknown-linux-musl`), `--profile release-router` (`-Oz`, fat LTO, cgu 1, `panic = "abort"`, `strip = true`), `cross` with the workflow's own `RUSTFLAGS`, `stat -c%s` of the linked ELF. Every row of the tables is one tree, one difference from the row above it.

| armv7, `release-router` | file | Δ |
| --- | --- | --- |
| 1.98.1, prebuilt `std` (the tree before the pin moved) | 3 762 124 B | — |
| 1.99.0, prebuilt `std` | 3 766 284 B | +4 160 (+0.1 %) |
| nightly-2026-09-17, prebuilt `std` | 3 766 292 B | +8 (the nightly itself is worth nothing) |
| nightly + `-Z build-std=std,panic_abort` | 3 569 644 B | −196 648 (−5.2 %) |
| nightly + `-Z build-std=std,panic_abort` + `-Cpanic=immediate-abort` | 3 162 620 B | −407 024 (−11.4 %), −599 504 (−15.9 %) against 1.99.0 |
| 1.99.0 + `-Cjump-tables=no` (its own A/B, not a step of the chain above) | 3 647 500 B | −118 784 against 1.99.0 (−3.2 %) |

| mipsel, `release-router` | file | Δ |
| --- | --- | --- |
| nightly + `-Z build-std` (`Cross.toml`, as shipped) | 4 804 684 B | — |
| + `-Cjump-tables=no` | 4 657 220 B | −147 464 (−3.1 %) |
| + `-Cpanic=immediate-abort` | 4 135 460 B | −521 760 (−11.2 %) against the row above, −669 224 (−13.9 %) against the baseline |

* **The toolchain bump is free on this row, and it does not make it static-PIE.** 1.99.0 against 1.98.1 on armv7: +4 160 B (+0.1 %) — and the nightly-2026-09-17 row with the shipped `std` lands 8 B away, so the +4 160 B is the toolchain rather than the three std-API edits of the commit that moved the pin (the 1.98.1 row is the tree before them: `from_utf8_lossy_owned` is 1.99-only, so it cannot be built there). `file` still reports `ELF 32-bit LSB executable, ARM … statically linked`: 1.99's `static_position_independent_executables` on the gnu/musl targets did not change this artifact's shape.
* **Every armv7 row was measured twice — once while the review's edits were still landing, once on the frozen tree — and the three sizes are byte-identical across the two passes** (3 766 284 / 3 647 500 / 3 162 620). The mipsel rows were built after the edits and only once; their two deltas are each a single flag against the row above.
* **`std` from source is worth 5.2 %.** `-Z build-std=std,panic_abort` rebuilds `std`/`core` with the profile's `-Oz` + fat LTO + one codegen unit instead of the shipped `std`'s own flags. `armv7` is the row that does not use it; both MIPS rows already do (`Cross.toml`).
* **The panic strategy is the larger half, and since 1.99 it is a strategy, not a feature.** `-Z build-std-features=panic_immediate_abort` now fails inside `core` with `panic_immediate_abort is now a real panic strategy! Enable it with panic = "immediate-abort" in Cargo.toml, or with the compiler flags -Zunstable-options -Cpanic=immediate-abort`. The profile spelling additionally needs `cargo-features = ["panic-immediate-abort"]` — nightly **cargo** for every build of that profile; the flag spelling needs nightly rustc only.
* **The mechanism, read off the bytes rather than argued:** the shipped `mipsel` binary carries `panicked at`, `RUST_BACKTRACE` (×3), `index out of bounds`, `capacity overflow` and `crates/dpi-core/src/net/tls.rs`; the `immediate-abort` `armv7` binary carries none of them. One `panicked at ` fragment survives because `main.rs`'s panic hook calls `PanicHookInfo::to_string()` — `set_hook` keeps that formatting reachable although the immediate strategy never calls the hook.
* **`-Cjump-tables=no` is a size win on both router arches** (−3.2 % / −3.1 %; 1.93 stabilized the flag, it was `-Zno-jump-tables`). It cannot be a profile key, so it belongs in a row's `rustflags` — never in `.cargo/config.toml`'s `[build] rustflags`, which would hit dev and test builds too.
* **None of the three is adopted yet, and not for a size reason.** The panic strategy takes the panic message, `dpi_detector_crash.log` and the terminal restore with it — a product decision, not a codegen one. `-Cjump-tables=no` and `-Z build-std` either move a row onto a nightly toolchain or trade the row's stated priority (`CPU first, then RSS, then size`) for a size win whose **CPU half is unmeasured**: the numbers here are file sizes, and what would let them land is a router pass of §2.6's shape — one tree, built and run with and without the flag, tests 1/2/6, CPU + RSS + file.
* **Resolved: nightly pin and cross images now agree for the MIPS rows.** At the time of the measurement above, `ghcr.io/cross-rs/mipsel-unknown-linux-musl:0.2.5` shipped glibc 2.27 while `nightly-2026-09-17`'s host `std` needed ≥ 2.30 (`gettid@GLIBC_2.30`, the thread ID 1.91 added to panic messages), so build scripts failed inside the container (`nightly-2026-09-02` was used to build the tables above). `Cross.toml` now pins glibc ≥ 2.31 `main` image digests (Ubuntu 20.04 for MIPS, Ubuntu 24.04 for ARM/Android) and `.github/workflows/release.yml` pins `nightly-2026-12-25` across all three `-Z build-std` rows.

---

## 3. Router Specifics (MIPS, ARM, OpenWrt, Keenetic, Entware)

1. **UPX is a fallback, not the default:**
   * The plain binary is what the installer prefers. Three router targets (`armv7`, `mipsel`, `mips`) additionally ship a `-upx` variant, and `install.sh` switches to it only when the target has less than 200 MB free (`DPI_UPX=1` forces it, `DPI_UPX=0` forbids it).
   * On routers the SquashFS filesystem compresses binaries with the **XZ / LZMA** algorithm directly on the Flash memory, so the plain ELF is already stored compactly.
   * A normal Linux ELF is loaded by the kernel page by page (4 KB demand-paging via `mmap`), while a UPX binary unpacks its whole image before `main`. **Measured on the target** — the same router (MT7621, 512 MB), one session, the two `mipsel` artifacts of `v5.0.0-alpha.20` (`install.sh` with `DPI_UPX=1` for the packed one), `/opt/bin/time -v` for the rusage numbers (peak RSS is `ru_maxrss`, not a sample), tests 0 / 2 / 4 / 1:

| build | peak RSS, 0 / 2 / 4 / 1 | file | anon | CPU (user+sys), 0 / 2 / 4 / 1 |
| --- | --- | --- | --- | --- |
| `dpi-detector-linux-mipsel` (4.94 MB) | 6216 / 6704 / 7692 / 6764 kB | 3996 kB | 2096 kB | 2.3 / 5.3 / 9.8 / 34.6 s |
| `dpi-detector-linux-mipsel-upx` (1.57 MB) | 6392 / 6740 / 7792 / 7100 kB | 4 kB | 6820 kB | 4.5 / 6.0 / 10.6 / 34.5 s |

   * The `file` and `anon` columns are one-second samples of `/proc/<pid>/status` during test 2, and they are the finding: **the peak is the same within a few hundred kB, but the pages are a different kind.** The packed build's ~4.7 MB of code is anonymous and dirty — the part §2.8 names as what an OOM kill comes from — where the plain build's ~4 MB is file-backed and clean, which the kernel drops and re-faults from flash under pressure. So the claim that stood here ("instantly inflates RSS by several megabytes") is not what this box shows; the cost of UPX is the reclaimability of the code plus the unpack's processor time, ~0.7–2.2 s per run (2.1 s against a 2.3 s test 0, and nothing measurable against the 35 s test 1). UPX stays reserved for flash-tight devices, which is the trade this section is about.
2. **100% self-containment (Static Musl):**
   * Builds for `mipsel-unknown-linux-musl`, `mips-unknown-linux-musl` and `armv7-unknown-linux-musleabihf` are built with static Musl libc (`+crt-static`), which allows running the utility on any firmware without installing external libraries into `/opt/lib`.
3. **Keeping DoH HTTP/2 (`http2`):**
   * The HTTP/2 stack is kept for authentic emulation of modern browser requests to DoH resolvers (Cloudflare, Google, AdGuard, Quad9). It is the published `http2` crate — h2's own source with the request-shape knobs as API — not a fork of our own: the `h2` patch this tree used to carry is gone (§2.10).
