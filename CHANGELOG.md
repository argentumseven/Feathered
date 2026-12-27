# 1.5.0 - 2026-12-27

## Changed

- `install-offline.sh` asks the target's package manager for the packages you requested and lets it choose dependencies from the bundle. It used to force every bundled package to its exact version, which upgraded half of tightly coupled sets a normal server already has and made the package manager refuse the install. A requested package that is already installed at the bundled version or newer is skipped, so running the installer again is harmless and nothing is downgraded. A version you chose while building is still installed exactly. `FEATHERED_EXACT_PLAN=1` brings back the old behaviour.
- New bundles include the offline installer by default. It depended on "Also generate repository metadata", which was off, so a default build had packages but no installer. The option now says what it controls.
- Security checks are opt-in. A build records what it could not verify and continues; tick "Stop before downloading if anything could not be verified", or pass `--stop-on-trust-findings`, to stop instead. `install-offline.sh` no longer refuses unsigned packages unless `FEATHERED_REQUIRE_SIGNED=1` is set, or the bundle was built with vendor signatures required and confirmed for every package. `FEATHERED_ALLOW_UNSIGNED=1` still works for such bundles. Checksums are always verified.
- A differential bundle no longer refuses a target whose copies of omitted dependencies differ from the baseline. It says so and leaves the decision to the package manager. A requested package that the bundle left out must still be installed.
- Presets are no longer offered where the distribution does not have their packages: OpenJDK 17 on CentOS Stream 10, Rocky Linux 10, AlmaLinux 10, Fedora 44 and 45, Debian 13 and Devuan 6, and Buildah and Skopeo on Artix. Feathered does not substitute another Java version.
- VKS node bundles can record the VKS platform release, the vendor's Kubernetes release and the image builder generation. Packages are pinned to an existing node only when its inventory is loaded, and the Image Baker handoff is now plain notes instead of a file that looked ready to run.

## Fixed

- Bundles for Rocky Linux, AlmaLinux and RHEL 8 can be built again:
  - Their BaseOS package list is no longer rejected for its size. Every kernel build repeats the same symbol list, so Rocky Linux 8 lists 5.4 million dependency entries of which 85,000 are distinct. Feathered now keeps one copy of each, which cuts the memory for that list from 1.6 GB to 155 MB and loads it about 40% faster. The new limits leave room for these lists to keep growing; `FEATHERED_MAX_RPM_METADATA_RELATIONSHIP_RECORDS` and the new `FEATHERED_MAX_RPM_METADATA_EXPANDED_BYTES` change them.
  - Writing the bundle's module metadata no longer crashes. Unquoted stream names such as `1.20` were read as numbers, which also turned them into `1.2`.
  - Module streams are chosen as DNF chooses them. Several builds of one stream counted as ambiguous, which blocked Perl, Python 3.6, Ruby, MariaDB and, on AlmaLinux, Apache. A default stream that the target's enabled or disabled streams rule out is left out by itself, instead of blocking every module linked to it.
  - A dependency on a file that the package list leaves out, such as the one `platform-python-devel` has, is looked up in the repository's file list. This applies to every RPM distribution, and the file list is read only when a build needs it.
  - RPM packages are indexed once per analysis instead of once per pass, and freeing that index no longer freezes the window. Analyzing Docker on Rocky Linux 8 takes about a fifth less time.
  - The CodeReady Builder source uses the name PowerTools on release 8. It pointed to an address that does not exist.
  - The Container Tools suite preset is no longer offered on release 8, where it is a module instead of a package. Use the Podman + Buildah + Skopeo preset.
- The Cockpit and Storage presets build on Enterprise Linux 10, as does any bundle that includes a kernel on release 8, 9 or 10. RPM packages can carry rules such as "if `sdubby` is installed, it must be newer than 1.0-3". Without a captured inventory, Feathered adds the package such a rule asks for, but it also failed when no source had that package:
  - A rule no longer blocks the bundle when no enabled source has the package it is about. It still does when a source offers that package, or when the bundle or the captured target contains it.
  - A rule with extra parentheses, such as `((linux-firmware >= 20250521) if linux-firmware)`, is read correctly.
- AlmaLinux 10.2 can be used as a source. Its package list was over the size limit.
- An RPM package that provides a name without a version satisfies a requirement for any version of that name, as RPM itself decides. Bundles with `lvm2` on Fedora failed because of this.
- On CentOS Stream, BaseOS and AppStream have the same priority. AppStream packages could be replaced by older BaseOS ones, whose exact dependencies then conflicted.
- APT sources that list architecture-independent packages separately, such as Devuan, are read completely.
- Bundles with the DNS server `bind` build on Enterprise Linux 9, and with `bind9.16` on release 8. Their dependency rules of the form `((A and B) if C)`, and plain `(A and B)` rules, were reported as unsupported.
- Choosing an ISO on Windows no longer fails now and then with "no drive letter returned". Windows assigns the letter shortly after mounting, so Feathered now waits up to 15 seconds for it. If there still is none, the message says that the image is mounted and what to do.
- Feathered no longer crashes now and then while closing. Quitting during an online lookup or a build could end the process with a segmentation fault. It now stops that work when the window closes and waits up to two seconds for it.
- The window no longer freezes while package lists are read. In a test with Ubuntu 24.04 and Docker the longest pause fell from 7 seconds to half a second, and with Rocky Linux 9 thirty pauses became one.
- The APT installer works from a home folder or a USB drive that only one user can open. APT read the bundle as its own unprivileged user and failed with "Permission denied". The same is fixed for pacman's download user.
- The RPM installer no longer reports failure after a successful install when run through `sudo` by a normal user.
- On Arch-family targets, installing a second bundle that is not newer than the last one no longer fails with "target not found".
- Requiring signatures works on targets with RPM 6, such as Fedora 44. It names imported keys by fingerprint, so every key was reported as missing.
- The installer runs on Enterprise Linux 8, whose Python 3.6 is not available as `python3`.
- The installer runs as root on systems without `sudo`, and explains what to do when the package manager refuses the install.
- The payload cache no longer grows without limit. `.feathered-cache` kept a copy of every package from every build forever, so refreshing a bundle repeatedly filled the output drive (and, with the output on removable media, the transfer drive). It is now bounded: after each build, including a failed or cancelled one, entries the build did not use are expired after 30 days and then trimmed least recently used first to 2 GiB, while everything the build used is kept so a retry can still resume. Abandoned temporary files, orphaned payloads and dangling index entries are removed as well, and an older oversized cache is trimmed by the next build. Tune with `FEATHERED_PAYLOAD_CACHE_BYTES` and `FEATHERED_PAYLOAD_CACHE_DAYS`; `FEATHERED_PAYLOAD_CACHE_BYTES=0` turns the cache off.
- A payload-cache problem no longer fails the build. A cache folder that was a symlink, group- or world-writable or owned by another user, a full disk while keeping a copy, or a malformed index entry aborted the build even though the package had already downloaded and verified. Feathered now logs one line per build and downloads as needed. The cache also declines to take the last 512 MB of free space, and a partly copied restore is removed.
- Cache entries that can never restore are removed instead of being retried by every later build: tampered payloads, malformed index entries, and index entries whose payload is gone. An entry that fails a build's verification is kept, because that can be caused by the build's policy or an unreachable evidence source; a successful download replaces it.

# 1.4.1 - 2026-10-17

## Fixed

- Resolve virtual workload roots through advertised RPM, APT and pacman providers, preserving architecture, source restrictions and concrete installer identities. This restores Debian's `dnsutils` and `postgresql-contrib` workloads when their implementations expose virtual names.
- Support nested RPM WITH/OR conditional dependencies, conditional OR predicates and parenthesized versioned leaves in forward resolution and captured installed-state validation. Keep alternate valid providers available during dependency backtracking.
- Scope live workload checks to the required vendor repositories, preserve Kubernetes flat APT layout, report unavailable sources per workload, and keep distinct source identities separate in the metadata cache.
- Select observed stable releases for the live matrix. Known Debian/Devuan development targets use their base archive without invented stable update/security pockets.
- Use `syslog-ng` and its init companion for Arch/Artix logging presets while retaining `rsyslog` for RPM and DEB targets.
- RPM dependency resolution can now fall back to an older build of the same package. Retry bookkeeping keyed candidates by package name, so when the newest build of a provider had an unsatisfiable dependency or a conflict, an older build that installs cleanly was never tried and the request was reported unresolved. Candidates are now told apart by exact identity (NEVRA within one source), as the APT and pacman resolvers already did. Requested roots are not downgraded, a fallback is explained in the package's selection reason, and the search stays within the existing resolution pass budget.
- RPM and APT provider backtracking only reconsiders choices on the failing dependency chain. Previously an unresolved requirement could be blamed on any provider choice in the closure, which re-solved the whole request up to the pass limit and returned a closure shifted onto unrelated alternates or older builds. A request with a genuinely missing dependency no longer retries unrelated choices (about 12 times faster for RPM on an 18,000-package test repository, 8 times for APT on 12,000), and a failure is reported against the most-preferred candidates rather than the last one tried.
- Name the cause when an APT dependency exists only for another architecture, instead of the generic "none satisfy the requested version/architecture".

## Documentation

- State what running `install-offline.sh` directly does and does not protect against, and when to use `trusted_receiver.py`. Neither path is required and no defaults change.
- Document that an APT bundle targets one architecture plus `all`.

## Release automation

- Package complete source and signed Windows distributions with checksums. Publish tag releases only after the existing source, native package-manager, Linux installation, static-analysis and signed production-build gates pass for the same commit.

# 1.4.0 - 2026-09-27

## Added

- Native dark Windows title bars for the main window and Tk dialogs, matching the app header on Windows 11 and using the dark frame on supported Windows 10 versions.

- Flag beta and development-series options in dropdowns. Release, workload package version and Kubernetes minor lists show pre-release rows highlighted yellow and tagged "· beta"; end-of-life Kubernetes minors are dimmed; workloads that the selected init system precludes are tagged "· incompatible". The closed field turns yellow when a beta is selected and the Distribution page explains why and names the newest released alternative. Stored values are unchanged.
- Learn beta identities from the same live observation that lists releases: the archive's devel/testing/unstable aliases for APT targets, and "Beta"/"Preview" qualifiers on vendor release pages. Ubuntu series whose release month has not arrived are flagged offline. Beta identities persist in the release cache.

## Fixed

- Redact encoded credential query names in logs and error text, and remove overlapping registered secrets longest-first.
- Confine redirects when the current request URL or headers carry credentials, even if the configured repository URL is public.
- Correct the repository-selection sort-key typing so the pinned static-analysis gate accepts the release.
- Preserve native confirmation answers when themed dialogs cannot render; failed custom choices cancel instead of accepting their default.

- Default the release, workload and Kubernetes minor selectors to the newest stable option instead of the first list entry, which could be a development series or an init-incompatible workload. Explicit operator choices are still kept.
- Refresh workload versions only from sources the build would accept; init-incompatible or foreign-target sources no longer supply versions that preparation later rejects.
- Accept Arch epoch package filenames with a decimal pkgrel (e.g. foo-2:3.0-1.1). They were truncated and rejected as absolute URLs.
- Apply refreshed release state on the Tk thread before repopulating the release list, and update the in-memory profile even if the release cache cannot be written.

- Check selected packages against retained installed conflicts in both directions, including Debian Breaks. Preserve conflict metadata during target capture and loading.
- Resolve RPM user() and group() requirements through package or installed providers instead of ignoring them.
- Keep failed module dependency groups from blocking unrelated nonmodular builds. Preserve module diagnostics for affected requests and shared-platform checks for selected modular packages.

- Include module runtime dependency streams in RPM plans and resolve contexts against captured streams and platform state.
- Preserve required module metadata from repositories that contribute no selected RPMs.
- Apply active module filtering to nonmodular virtual providers and honor demodularized package names.
- Match RPM dependencies without a release against all releases of the required version.
- Keep package-only RPM acquisition independent of module context solving.

- Keep both Windows interpreter checks aligned with the CPython installer pin.

- Show HTTP transport warnings on Repositories and Provenance and Keying, including Devuan's default sources. Recommend a trusted archive keyring without requiring one or changing acquisition defaults.
- Label archive keyrings as configured or bypassed instead of claiming a completed signature check.
- Distinguish gpgv signature verification from gpg bundle signing in GUI controls and setup help.

## Changed

- Add real modular RPM scenarios to the required native DNF gate. Keep receiver-side DNF transaction validation and existing provenance defaults.

- Update staged GnuPG to 2.5.22, PyInstaller to 6.22.3, and the Windows build interpreter to CPython 3.13.15, with matching SHA-256 pins.
- Document the completed internal split, retained compatibility interfaces, and current release checks. Historical validation reports remain historical evidence.

# 1.3.0 - 2026-09-14

## Added

- Linux GUI and CLI source installation with per-user launchers, desktop integration, and offline wheel-directory support.
- SHA-512 and SHA-384 APT Release manifest support alongside SHA-256, including matching by-hash index URLs.

## Changed

- Arch Linux built-in repositories use the official Fastly mirror instead of the geo-routed hostname.
- Installed inventory is optional for Arch, Artix, and VKS workflows. When no inventory is loaded, dependency planning falls back to repository-derived closure instead of blocking the build.
- Receiver preflight only requires a target inventory for plans that explicitly declare an inventory-backed baseline.
- Independent-evidence tooltips are dismissed when their source widgets or wizard panes are hidden or destroyed.
- Vendor-backed workloads keep their requested roots tied to the workload repository while every other enabled compatible repository can participate in dependency resolution. Package-only acquisition remains an explicit workload option and becomes the fallback when no separate dependency provider remains enabled.
- VKS node OS package additions is a contextual package workflow over the normal package chooser and resolver. VKS policy, optional baseline pinning, advisories, and Image Baker output are derived from that shared selection instead of using a separate package engine.

## Fixed

- Corrected Ubuntu APT index verification when Release metadata publishes package indexes under SHA-512 rather than SHA-256.
- Allowed valid empty APT pockets to remain selected in repository mirror builds instead of treating zero package records as a failed source.
- Empty Ubuntu update and security pockets now explain that the indexes are valid and that no packages have been published to the selected pocket yet.
- Missing APT suites are reported from the repository's advertised `dists/` entries, including an explicit Docker CE message when the selected Ubuntu suite is not published.
- Corrected checksum inspection for empty APT repositories so the provenance view can call the APT explanation helper without a runtime NameError.
- Corrected stale TLS-certificate diagnostics that could count hosts from earlier repository checks.
- Corrected the independent-evidence "Testing..." tooltip so it cannot remain above unrelated wizard pages after navigation.
- Corrected bundle-characterization tests so runtime Python and zstandard versions do not make golden output platform-specific.
- VKS node OS package additions now use the shared exact-package chooser with clear empty-state guidance instead of presenting an unpopulated selection plan.
- Exact package roots and prior analysis are cleared when the Content choice changes, preventing packages selected in another mode from carrying into VKS analysis.
- VKS-specific state is cleared when its Content context or target compatibility is lost, while navigation and downstream dependency choices preserve the active VKS context.
- RHEL CDN repositories selected for Docker or other vendor workloads remain dependency providers even before entitlement is configured; missing entitlement now blocks authenticated analysis/build access instead of silently forcing package-only mode.
- Bundle provenance now derives OpenPGP assurance from completed repository signature checks instead of configured keyrings. The compatibility `signature_verification` field claims `openpgp` only when every participating repository was verified, while `repository_signature_verification` records `none`, `partial`, or `all` with verified and total repository counts.
- OpenPGP integration tests now report missing tooling as an explicit skip and fail on key-generation, export, signing, or verification setup errors. The required Linux release gate installs both `gpg` and `gpgv` so those checks execute there.
- Custom repositories can declare vendor-specific sensitive query fields and separately opt selected bearer fields into same-origin child-URL inheritance. Declared fields participate in credential detection, redirect confinement, redaction, and portable build-spec replay.
- Exact-package validation failures return to the package chooser on Repositories instead of an unrelated Content control.
- Package downloads now report bytes transferred while each artifact is streaming, including aggregate progress, transfer rate, and estimated time remaining.
- RPM receiver preflight preserves coinstalled versions with the same package name and architecture, including install-only kernel packages.
- Trusted receiver installation stages the complete bundle into a root-owned read-only tree before verification and execution.
- The standard-library zstd fallback enforces the metadata expansion limit while decompression is still in progress.
- Repository transport type annotations no longer contain an unresolved `Set` name.
- Repository maintenance rejects symbolic links inside the selected repository root instead of following package links outside it.
- Source integrity manifests are generated from the final merged tree instead of being tracked as merge-sensitive source files.
- Repository-relative URL validation canonicalizes nested percent encoding to a fixed point with a bounded fail-closed limit before containment checks.
- Windows and Linux source dependency installation uses a hash-locked binary-wheel runtime requirements file.

# 1.2.12 - 2026-09-11

## Added

- Tk-free preparation and execution path for saved build specifications.
- Public command-line build workflow with explicit runtime credential/trust inputs.
- Kubernetes release/EOL knowledge refresh with cached last-known-good data and bounded recovery behavior.
- Improved target-inventory and source-policy replay for deterministic headless builds.

## Changed

- Build workers consume frozen request state instead of reading live Tk variables.
- Exact saved package identities are resolved against current metadata without silently replacing the requested version.
- Mirror selection, source settings, signing choices, differential baseline state, and output naming are carried through the frozen build request.
- Trust findings, conflict decisions, package-only decisions, and existing-output publication policies use explicit service interfaces shared by GUI and headless execution.
- Repository/source participation is represented through typed scope and capability records.

## Fixed

- Corrected GUI state and rendering issues in differential, Kubernetes, and repository-selection workflows.
- Corrected release-state leakage between tests and several source-selection edge cases.
- Corrected CLI success handling so a successful exit requires an actual published output directory.
- Made randomized resolver-oracle reproduction deterministic across `PYTHONHASHSEED` values.
- Corrected cancellation and validation reporting in prepared/headless execution.

# 1.2.11

- Removed remaining build-worker dependence on live Tk state.
- Routed trust, conflict, and waiver decisions through injectable policies so builds can run without a GUI event consumer.
- Strengthened worker cancellation and completion handling.

# 1.2.10

- Unified the reported application version across GUI, provenance, and runtime identifiers.
- Corrected source-method and repository-pane state transitions.
- Added release/version consistency checks.

# 1.2.9

- Introduced immutable `BuildSpec` capture for target, content, sources, mirror settings, output policy, and provenance settings.
- Established the frozen-request boundary used by later headless execution work.

# 1.2.8

- Corrected a startup failure in the modularized UI.
- Added real application-construction coverage so composition/startup failures are detected directly.

# 1.2.7

- Stabilized footer/status rendering for large conflict and failure messages.
- Improved unified-mirror conflict presentation and operator decision handling.

# 1.2.6

- Isolated transaction-repository and mirror-repository state so acquisition modes cannot contaminate one another.
- Added explicit unified-mirror behavior and repository-universe separation.

# 1.2.5

- Corrected generated local repository URLs for paths containing spaces and other escaped characters.
- Hardened direct-install path handling for APT, DNF/YUM, and pacman outputs.

# 1.2.4

- Strengthened repository participation, target-state reconciliation, exact root requests, retained-package relationship handling, differential receiver prerequisites, and publication/cache contracts.
- Added conservative Arch full-upgrade planning and richer RPM module-metadata preservation.
- Added source-tree integrity manifest generation and verification.

# 1.2.3

- Added independent repository evidence relationships and conditional evidence policies.
- Added separate mirror publications and explicit unified-mirror conflict/equality rules.
- Strengthened transactional publication, signed-bundle invalidation rules, release-state discovery, APT release identity checks, and security-sensitive URL handling.
- Expanded native package-manager conformance coverage and assurance semantics.

# 1.2.2

- Added authenticated bundled-verifier policy for frozen Windows releases.
- Made required native-conformance tiers fail when unavailable instead of silently passing as skipped.
- Expanded release signing, source integrity, and verifier-integrity gates.

# 1.2.1

- Added armored OpenPGP keyring handling and bounded validation.
- Hardened the Windows production build and release manifest/checksum generation.
- Added optional Authenticode signing support.

# 1.2.0

- Split the former monolithic application implementation into responsibility-oriented modules under `feathered_app/` while retaining the public `App` surface.
- Added architecture documentation and compatibility routing for existing integrations/tests.
