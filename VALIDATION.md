# Release verification

Source completion and binary release acceptance are separate decisions. The
current architecture is described in `feathered_app/ARCHITECTURE.md`.
`validation/` is an output directory: gate runs write their evidence there and CI
publishes it as workflow artifacts. It is not tracked in Git.

## Required checks

Run from the repository root with the runtime dependencies and the configured
analysis tools installed:

```bash
python check_python_sources.py
python -m mypy
python check_host_contracts.py
ruff check .
python check_installer_syntax.py
python write_source_manifest.py
python verify_source_checksums.py
python release_test_runner.py
```

On a headless Linux development host with Xvfb and xauth installed:

```bash
FEATHERED_USE_XVFB=1 python release_test_runner.py
```

The release runner collects the full test corpus and executes it in bounded
batches. It reconciles test IDs with setup, call, and teardown results. Missing,
stale, incomplete, skipped, or contradictory evidence fails according to the
platform policy. Normal pytest reporting and shutdown remain enabled. A zero
subprocess exit alone is insufficient.

## Current run output

The default report directory is `validation/release-gate/`:

- `SUMMARY.md`: outcome counts, source identity, interpreter, and environment.
- `summary.json`: individual outcomes and subprocess status.
- `collection.json` and `batch-NNN.json`: collection and phase records.
- `*.log`: normal diagnostics, including crashes and timeouts.

Use `--report-dir PATH` to choose a different directory and `--timeout SECONDS`
to change the default 300-second collection/batch deadline. A timeout fails the
gate and stops the child process tree.

`SOURCE-SHA256.json` is generated from the final tree and ignored by Git.
Generate it after edits or merges, then verify the same tree. Validation reports
are excluded from the source manifest so that writing evidence does not change
the identity of the code it describes.

## Platform coverage

The Linux full-corpus gate requires Tk/display support, native package fixture
tools, gpg, and gpgv. It accepts no skips. Windows accepts only the explicit
file/reason pairs in `release_test_runner.WINDOWS_SKIPS`; those cases require
coverage in the Linux gate. Missing display, unrelated skips, collection skips,
deselection, xfail, and xpass fail release acceptance.

The GitHub workflows cover Windows source and media mounting, Linux installation,
native package-manager conformance, and static analysis. Production publication
requires the configured jobs for the same Git SHA, authenticated dependency
installation, the staged verifier, and the production signing path. A local
source test run does not establish that these remote jobs passed.

For version tags, the production job packages the verified signed distribution
and complete source tree, then publishes both archives and their SHA-256 list to
GitHub Releases. `prepare_release_assets.py --tag vX.Y.Z` requires the source
version, checked-out commit, tag target and production manifest to agree. It
rejects dirty/untracked source, stale integrity metadata and existing output.
Signing material is removed before packaging/publication. Branch builds do not
publish releases, and a failed mandatory job prevents publication.

### Making a self-signed release

1. Merge to `main`: a higher `FEATHERED_VERSION` in `core.py`, the changelog and
   `RELEASE-X.Y.Z.md`.
2. On GitHub, open **Actions**, **Publish release**, and click **Run workflow**.

There is nothing to fill in. `plan_release.py` takes the version from `core.py`,
waits for the tests of that commit on `main` if they are still running, and stops
with the reason when the tests failed, the release notes are missing or the
version is already released. GitHub creates the tag together with the finished
release, so a failed build leaves nothing to clean up: fix it and click again.

The workflow is `self-signed-release.yml`. It checks out the release commit
separately from the publication tooling, verifies all eight platform test jobs
against that exact source SHA, then uses the versioned automation builder with
the pinned wheel lock, complete Windows regression corpus and real ISO mount gate. The automation commit is
recorded separately from the application source commit. It fixes build-only
asset paths and extracts the authenticated GnuPG verifier with curl and 7-Zip.
Verifier acquisition/execution and rejection of corrupted input run before
certificate creation and the full Windows gate. The cached installer is checked
against the same upstream SHA-256 again during the production build.
The certificate is generated
with a non-exportable private key on the ephemeral worker. Trust is installed
only on that worker for signature verification and removed with the signing key
before artifact upload. Every signed PE must match that certificate and have a
timestamp. Downloads explicitly identify the certificate as self-signed; Windows
does not automatically trust this publisher. The public certificate and notice
are covered by the distribution manifest and archive checksums.

`prepare_release_assets.py --source-root PATH --tag vX.Y.Z --self-signed` is
required to package this variant; the default signed path rejects self-signed
metadata. The workflow never moves an existing tag or overwrites a release.

## Native RPM module coverage

`python native_conformance.py --require dnf` includes ordinary RPM dependency
checks and the modular scenarios in `native_dnf_modules.py`. It requires DNF 4,
rpmbuild, createrepo_c, modifyrepo_c, and the Python runtime dependencies. The
existing Rocky Linux 9 CI job supplies these tools.

The modular cases build RPMs with real modularity labels, load modulemd through
repository metadata, build Feathered bundles, and ask DNF to test transactions
using only those bundles. Cases cover a dependent stream without its own default,
a context selected by captured stream state, a platform-dependent context, and
rejection of a disabled runtime dependency, and an ordinary package request
alongside unrelated ambiguous module contexts. The positive cases also cover RPM
version requirements that omit a release, such as `runtime = 1.0`.

The ordinary DNF cases include hard `user()` and `group()` requirements and the
package providing those accounts. `native_installed_conflicts.py` adds four APT
simulation cases for selected and installed Conflicts/Breaks. They load captured
relationships, verify that Feathered reports the conflict, and independently
check native rejection using the emitted package and an isolated status file.

CI retains `tsflags=test`. A local dependency solve or download-only check is
useful evidence but does not pass that transaction gate. DNF 5 without modularity
support cannot substitute for this DNF 4 coverage.

## Historical reports

Earlier gate outputs were previously committed under `validation/`. They were
removed from the tree because they described earlier source revisions and were
not used as the current gate; they remain available in repository history.

## Dependency updates

Runtime installers consume `requirements-runtime.lock`; production builds consume
`requirements-build.lock`. Update the direct specification and complete lock
closure together. Verify the actual wheel hashes and platform tags. The release
build targets Windows x86-64 with CPython 3.13; Linux and Windows source installs
support the interpreter/platform combinations documented in the runtime lock.

`stage_gpgv.ps1` pins the official Windows GnuPG installer and SHA-256.
`install_windows_python.ps1` pins the release interpreter installer and SHA-256.
Update version, filename, hash, and associated tests together. GnuPG staging
extracts the authenticated payload with 7-Zip and executes the staged verifier;
it requires curl.exe and 7z.exe on the Windows build host. Python bootstrap
executes its separately pinned installer.
