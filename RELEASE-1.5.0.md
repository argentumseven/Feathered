# Feathered 1.5.0

This release makes bundles install reliably on real servers, brings back Enterprise Linux 8, and keeps the window responsive. It replaces 1.4.1; updating is recommended.

## Highlights

- **Installing works on servers that already have software on them.** `install-offline.sh` now asks the target's own package manager for what you requested and lets it pick the dependencies from the bundle. Before, it forced every bundled package to one exact version, and the package manager often refused.
- **Bundles include the installer by default.** A default build used to contain packages but no installer.
- **Rocky Linux, AlmaLinux and RHEL 8 can be built again**, including Perl, Python 3.6, Ruby and MariaDB.
- **More bundles build on Enterprise Linux 9 and 10:** Cockpit, Storage, anything that includes a kernel, and the DNS server `bind`.
- **The window no longer freezes** while package lists are read.
- **`.feathered-cache` no longer grows without limit.** After each build it is trimmed to 2 GB, or to what that build used if that is more.
- **Fewer interruptions:** no more crash on closing, and no more "no drive letter returned" when opening an ISO on Windows.

## What behaves differently

- **Security checks are opt-in.** A build records what it could not verify and carries on. To stop instead, tick "Stop before downloading if anything could not be verified", or use `--stop-on-trust-findings` on the command line. On the target, `FEATHERED_REQUIRE_SIGNED=1` refuses unsigned packages. Checksums are always verified.
- **To install every package at its exact bundled version**, as 1.4.1 did, run the installer with `FEATHERED_EXACT_PLAN=1`.
- **Some presets are hidden** on releases that do not have their packages, such as OpenJDK 17 on Debian 13 and Enterprise Linux 10 rebuilds.

The full list is in `CHANGELOG.md`. The README now shows each workflow step by step with screenshots.

## Downloads

| File | Use |
| --- | --- |
| `Feathered_1.5.0_windows_x64_self_signed.zip` | Windows. Extract the whole archive, then run `Feathered.exe`. |
| `Feathered_1.5.0.zip` | Linux, or running from source on Windows. See the README. |
| `Feathered_1.5.0_CodeSigning.cer` | The certificate that signed the Windows files. Only needed to check the signature. |
| `SHA256SUMS.txt` | Checksums of the other files. |

The Windows files are signed with a certificate made for this release, not one from a public authority, so Windows may warn about an unknown publisher. Its private key existed only on the build machine and was deleted after signing. `VALIDATION.md` describes how a release is tested.
