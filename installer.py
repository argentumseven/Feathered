"""Generate one receiver workflow from the resolved transaction contract."""
from pathlib import Path
import shlex
import sys

NO_INSTALLER_NOTE = (
    "This bundle was built as package files only, without install-offline.sh.\n"
    "To get the installer, build it again with \"Include the offline installer\" ticked\n"
    "in the Output Directories step (\"emit_repository\": true in a saved build spec).\n")

SEAL_CHECK = '''
if [ -f bundle-index.json ]; then
  : "${FEATHERED_OPERATOR_KEYRING:?Set FEATHERED_OPERATOR_KEYRING to your trusted operator public keyring}"
  gpgv --keyring "$FEATHERED_OPERATOR_KEYRING" bundle-index.json.asc bundle-index.json
  gpgv --keyring "$FEATHERED_OPERATOR_KEYRING" verify-bundle.py.asc verify-bundle.py
  python3 verify-bundle.py
fi
'''


def _rpm_short_key_ids(entries):
    """rpm stores imported keys as gpg-pubkey-<lower 8 hex of key id>-<stamp>.

    Verifier output gives a long key id or a full fingerprint, sometimes with
    trailing punctuation, so normalize to the form rpm will actually answer a
    query about.
    """
    out = []
    for entry in entries or ():
        raw = "".join(c for c in str(getattr(entry, "signing_key_id", "") or "")
                      if c in "0123456789abcdefABCDEF")
        if len(raw) >= 8:
            short = raw[-8:].lower()
            if short not in out:
                out.append(short)
    return out


def _rpm_vendor_signed(result, entries):
    """True only when every package this bundle ships verified against a vendor key.

    ``entries`` covers the artifacts actually written into the bundle. Packages
    the differential left on the target are not fetched by this transaction, so
    they are not part of this question. ``None`` means the caller supplied no
    provenance at all, which is not the same as "unsigned" and must not be
    optimistically resolved either way.
    """
    from provenance import VERIFIED_VENDOR
    if entries is None:
        return False
    entries = list(entries)
    if not entries:
        return False
    return all(getattr(e, "assurance", "") == VERIFIED_VENDOR for e in entries)


def _deb_chain_verified(entries):
    """True only when every shipped .deb reached a signed Release chain at build time.

    Mirrors ``_rpm_vendor_signed``: ``None`` or an empty list is absence of
    evidence, not evidence of verification. The generated APT source is always
    ``[trusted=yes]`` because Feathered's own Release file is unsigned, so this
    build-time record is all FEATHERED_REQUIRE_SIGNED=1 has to go on.
    """
    from provenance import VERIFIED_ARCHIVE, VERIFIED_VENDOR
    if entries is None:
        return False
    entries = list(entries)
    if not entries:
        return False
    return all(getattr(e, "assurance", "") in (VERIFIED_ARCHIVE, VERIFIED_VENDOR)
               for e in entries)


def _signatures_verified(result, family, entries):
    """True when signature evidence covers everything this bundle ships."""
    if family == 'deb':
        return _deb_chain_verified(entries)
    if family == 'rpm':
        return _rpm_vendor_signed(result, entries)
    return all(p.pgpsig for p in result.selected)


def _signatures_required(options):
    """Whether the operator chose to require vendor signatures for this build."""
    return bool(getattr(options, 'require_vendor_signatures', False)
                or getattr(options, 'require_vendor_signatures_by_vendor', None))


# Shared by every family. as_root is a function rather than a SUDO array:
# expanding an empty array under `set -u` is an error in the bash 4.2 that
# Enterprise Linux 7 ships.
PRELUDE = r'''#!/usr/bin/env bash
# Installs this bundle from the files next to this script. No network is used.
#
# Optional switches, set in front of the command (NAME=1 bash install-offline.sh):
#   FEATHERED_REQUIRE_SIGNED=1  refuse packages whose signatures cannot be confirmed
#   FEATHERED_EXACT_PLAN=1      install every bundled package at its exact bundled
#                               version, instead of only what was asked for and
#                               whatever that needs
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE"
if ! command -v python3 >/dev/null 2>&1; then
  if [ -x /usr/libexec/platform-python ]; then
    # Enterprise Linux 8 always has a Python for DNF, but not as python3.
    python3() { /usr/libexec/platform-python "$@"; }
  else
    echo 'ERROR: python3 is required on the target to verify and install this bundle.' >&2
    exit 1
  fi
fi
if [ "$(id -u)" != 0 ] && ! command -v sudo >/dev/null 2>&1; then
  echo 'ERROR: installing packages needs root, and sudo is not available. Run this as root.' >&2
  exit 1
fi
as_root() {
  if [ "$(id -u)" = 0 ]; then "$@"; else sudo "$@"; fi
}
install_failed() {
  echo >&2
  echo 'The install did not complete.' >&2
  echo 'If the package manager reported missing or conflicting dependencies, run' >&2
  echo 'target_inventory.sh (from the Feathered folder) on this machine, load the file it' >&2
  echo 'writes under "Installed inventory" in Feathered, and build the bundle again.' >&2
  if [ "${REQUIRE_SIGNED:-0}" = 1 ]; then
    echo 'If it reported a missing key or a bad signature: signatures are required here, so' >&2
    echo "import that vendor's key from a source you trust, then run this again." >&2
  fi
  if [ "${FEATHERED_EXACT_PLAN:-0}" = 1 ]; then
    echo 'FEATHERED_EXACT_PLAN=1 also replaces packages this machine already has. Without it,' >&2
    echo 'only the requested packages and what they need are installed.' >&2
  fi
  exit 1
}
# A file: URL is a URL, not a path. An unencoded space, '#' or '%' in the bundle
# directory makes APT reparse the sources.list line into a different suite and
# ignore this repository entirely, and makes the dnf/pacman URLs invalid. Air-gap
# bundles routinely land on removable media such as /media/user/My Passport, so
# encode the path rather than assuming it is URL-safe. Paths made only of
# [A-Za-z0-9/._~-] are returned unchanged, so this cannot alter a working case.
HERE_URL="$(python3 -c 'import sys, urllib.parse
sys.stdout.write(urllib.parse.quote(sys.argv[1]))' "$HERE")"
if [ -z "$HERE_URL" ]; then
  echo 'ERROR: could not express the bundle path as a file: URL.' >&2
  exit 1
fi
'''

# Checking signatures is opt-in. The policy the bundle was built with decides
# which way the switch points when the person installing says nothing.
SIGNATURES_OPTIONAL = r'''
REQUIRE_SIGNED="${FEATHERED_REQUIRE_SIGNED:-0}"
'''
SIGNATURES_REQUIRED = r'''
# This bundle was built with vendor signatures required, so they are required here
# too unless FEATHERED_ALLOW_UNSIGNED=1 is set.
REQUIRE_SIGNED=1
if [ "${FEATHERED_ALLOW_UNSIGNED:-0}" = 1 ]; then
  REQUIRE_SIGNED=0
fi
REQUIRE_SIGNED="${FEATHERED_REQUIRE_SIGNED:-$REQUIRE_SIGNED}"
'''

DEB_UNVERIFIED = r'''if [ "$REQUIRE_SIGNED" = 1 ]; then
  echo 'ERROR: signatures are required, but not every package in this bundle was' >&2
  echo '       authenticated through a signed Release file when it was built.' >&2
  echo '       See @SUB@/provenance.json for the packages concerned.' >&2
  exit 1
fi
echo 'NOTE: not every package was authenticated through a signed Release file when this'
echo '      bundle was built. FEATHERED_REQUIRE_SIGNED=1 refuses such bundles.'
'''

DEB_INSTALL = r'''
TMP_APT="$(mktemp -d)"
trap 'rm -rf "$TMP_APT" || true' EXIT
chmod 755 "$TMP_APT"
mkdir -p "$TMP_APT/lists/partial"
printf 'deb [trusted=yes] file:%s feathered main\n' "$HERE_URL" > "$TMP_APT/feathered.list"
# APT normally reads repositories as the unprivileged user _apt, which cannot
# enter a home folder or a USB drive mounted for one user, so read this one as
# root. Phased updates only spread load over live mirrors; everything here was
# already chosen when the bundle was built.
APT_OPTS=(-o "Dir::Etc::sourcelist=$TMP_APT/feathered.list" -o Dir::Etc::sourceparts=-
          -o "Dir::State::lists=$TMP_APT/lists" -o Acquire::Languages=none
          -o APT::Sandbox::User=root -o APT::Get::Always-Include-Phased-Updates=true)
as_root apt-get "${APT_OPTS[@]}" update
# `apt-get update` reports success for a source it parsed into a suite that does
# not exist, so confirm the bundle index was actually read before installing.
# Deliberately not piped into grep: under `set -o pipefail` an early-exiting
# reader can SIGPIPE apt-get and fail the check on a healthy repository.
APT_INDEXES="$(as_root apt-get "${APT_OPTS[@]}" indextargets || true)"
case "$APT_INDEXES" in
  *"Created-By: Packages"*) ;;
  *)
    echo "ERROR: APT did not index the bundled repository at $HERE." >&2
    echo "       Check that dists/feathered exists and is readable, and that the" >&2
    echo "       bundle path contains no characters APT cannot address." >&2
    exit 1
    ;;
esac
# Native solver checks retained installed packages and reverse dependencies.
as_root apt-get "${APT_OPTS[@]}" --simulate --no-remove install "${PLAN[@]}" || install_failed
as_root apt-get "${APT_OPTS[@]}" --no-remove install "${PLAN[@]}" || install_failed
'''

RPM_POLICY = r'''
GPGCHECK=0
if [ "$REQUIRE_SIGNED" = 1 ]; then
  GPGCHECK=1
  # The version of a gpg-pubkey entry is the short key ID, or since RPM 6 the
  # whole fingerprint, which ends with it.
  if ! IMPORTED_KEYS="$(rpm -q gpg-pubkey --qf ' %{VERSION}' 2>/dev/null)"; then
    echo 'ERROR: signatures are required, but no vendor signing keys are imported on this' >&2
    echo '       machine. Import them from the target distribution (/etc/pki/rpm-gpg) or' >&2
    echo '       another trusted channel with rpm --import, then run this again.' >&2
    exit 1
  fi
else
  echo 'NOTE: package signatures are not checked. FEATHERED_REQUIRE_SIGNED=1 checks them'
  echo '      against the vendor keys already imported on this machine.'
fi
'''

# The keys must already be in the target's rpmdb. A key shipped inside the
# bundle could only vouch for the bundle that carried it, which is the same
# circularity the receiver bootstrap refuses. Name the missing keys instead and
# let the operator import them from the target's own trusted source.
RPM_KEYS = r'''
if [ "$GPGCHECK" = 1 ]; then
  MISSING_KEYS=""
  for KEYID in @KEYS@; do
    case "$IMPORTED_KEYS " in *"$KEYID "*) ;; *) MISSING_KEYS="$MISSING_KEYS $KEYID";; esac
  done
  if [ -n "$MISSING_KEYS" ]; then
    echo "ERROR: vendor signing key(s) not present in the target rpm keyring:$MISSING_KEYS" >&2
    echo '       See @SUB@/VENDOR-SIGNING-KEYS.txt for the signer of each key.' >&2
    echo '       Import them from the target distribution (/etc/pki/rpm-gpg) or another' >&2
    echo '       trusted channel, then re-run. Do not import a key from this bundle.' >&2
    exit 1
  fi
fi
'''

RPM_INSTALL = r'''
PM=dnf
command -v dnf >/dev/null 2>&1 || PM=yum
TMP_REPOS="$(mktemp -d)"
# DNF's cache in here belongs to root. A failed cleanup must not turn a finished
# install into an error exit, which is what an unguarded trap does under set -e.
trap 'as_root rm -rf "$TMP_REPOS" || true' EXIT
cat >"$TMP_REPOS/feathered.repo" <<EOF
[feathered]
name=Feathered offline bundle
baseurl=file://$HERE_URL
enabled=1
gpgcheck=$GPGCHECK
localpkg_gpgcheck=$GPGCHECK
# Feathered's generated repomd.xml is not OpenPGP-signed, so repository-level
# metadata verification cannot be enabled here. Repository integrity for this
# bundle comes from SHA256SUMS.txt and, when sealed, the operator-signed
# bundle index -- not from repo_gpgcheck.
repo_gpgcheck=0
skip_if_unavailable=False
EOF
# DNF performs its native dependency/module/transaction checks before installation.
# No automatic erasure, module switch, or remote repository fallback is allowed.
# skip_if_unavailable=False keeps an unreadable bundle repository a hard failure
# rather than an empty transaction resolved against nothing.
as_root "$PM" --setopt="reposdir=$TMP_REPOS" --setopt="cachedir=$TMP_REPOS/cache" --disablerepo='*' --enablerepo=feathered install "${PLAN[@]}" || install_failed
'''

ARCH_UNSIGNED = r'''if [ "$REQUIRE_SIGNED" = 1 ]; then
  echo 'ERROR: signatures are required, but some packages in this bundle have none.' >&2
  exit 1
fi
'''

ARCH_INSTALL = r'''
SIGLEVEL='Never'
if [ "$REQUIRE_SIGNED" = 1 ]; then
  SIGLEVEL='Required DatabaseOptional TrustedOnly'
else
  echo 'NOTE: package signatures are not checked. FEATHERED_REQUIRE_SIGNED=1 checks them'
  echo "      against this machine's pacman keyring."
fi
TMP_CONF="$(mktemp)"
trap 'rm -f "$TMP_CONF" || true' EXIT
# Inherit the target's own [options] (IgnorePkg, HoldPkg, NoUpgrade, NoExtract,
# GPGDir, CacheDir, ...) so this -Syyu honours the administrator's pins and
# exclusions, then replace every repository with the bundle alone. DownloadUser
# is left out: that unprivileged user cannot enter a home folder or a USB drive
# mounted for one user.
if [ -r /etc/pacman.conf ]; then
  awk '/^[[:space:]]*\[/ { inopt = ($0 ~ /^[[:space:]]*\[options\][[:space:]]*$/) }
       inopt && !/^[[:space:]]*DownloadUser[[:space:]]*=/' /etc/pacman.conf >"$TMP_CONF"
fi
if ! grep -q '^[[:space:]]*\[options\]' "$TMP_CONF"; then
  printf '[options]\nArchitecture = auto\n' >"$TMP_CONF"
fi
cat >>"$TMP_CONF" <<EOF
[feathered]
SigLevel = $SIGLEVEL
Server = file://$HERE_URL/packages
EOF
# Synchronization and the upgrade of whatever this bundle carries for the target
# are one native transaction, so nothing is left half upgraded. The doubled y
# matters: every bundle calls its repository "feathered", and pacman otherwise
# keeps the list of a previously installed bundle unless this one is newer.
as_root pacman --config "$TMP_CONF" -Syyu ${PLAN[@]+"${PLAN[@]}"} || install_failed
'''


def write_installer(output, directory, result, options, family, metadata,
                    provenance_entries=None):
    import core
    from transaction_model import installation_roots
    output, directory = Path(output), Path(directory)
    sub = directory.relative_to(output).as_posix()
    source = Path(getattr(sys, '_MEIPASS', Path(__file__).parent)) / 'receiver_preflight.py'
    (output / 'receiver-preflight.py').write_bytes(source.read_bytes())
    # The full resolved plan, one native argument per package. It is what
    # FEATHERED_EXACT_PLAN=1 installs; by default it is only a record.
    from types import SimpleNamespace
    args = installation_roots(SimpleNamespace(roots=result.selected), family)
    (directory / 'TRANSACTION-ARGS.txt').write_text('\n'.join(args) + '\n', encoding='utf-8')
    preflight = 'python3 receiver-preflight.py ' + shlex.quote(sub + '/INSTALLATION-CONTRACT.json')
    checks = ['echo ' + shlex.quote('Suggested workload check: ' + cmd)
              for cmd in core.meta_str_list(metadata, 'verification_commands')]
    script = PRELUDE + (SEAL_CHECK.replace('[ -f bundle-index.json ]', 'true') if options.sign_bundle_index else SEAL_CHECK) + f'''
{preflight}
( cd {shlex.quote(sub)} && sha256sum -c SHA256SUMS.txt )
# Ask for the packages in REQUESTED-ROOTS.txt that are not here yet and let the
# package manager choose their dependencies from this bundle. Forcing the whole
# plan in TRANSACTION-ARGS.txt would also upgrade packages this machine already
# has, often half of a tightly coupled set, which native solvers refuse.
PLAN_TEXT="$({preflight} --install-args)"
mapfile -t PLAN < <(sed '/^[[:space:]]*$/d' <<<"$PLAN_TEXT")
'''
    if family != 'arch':
        # Arch-family installs are full upgrades and still have work to do.
        script += '\n'.join([
            'if [ "${#PLAN[@]}" -eq 0 ]; then',
            "  echo 'Everything this bundle was built to install is already here. Nothing to do.'",
            *('  ' + line for line in checks), '  exit 0', 'fi', ''])
    # Required for the build and confirmed for every package: keep requiring
    # them. A requirement that covered only one vendor was already enforced
    # while building, and the rest could not pass a check here.
    verified = _signatures_verified(result, family, provenance_entries)
    script += SIGNATURES_REQUIRED if verified and _signatures_required(options) else SIGNATURES_OPTIONAL
    if family == 'deb':
        if not verified:
            script += DEB_UNVERIFIED.replace('@SUB@', sub)
        script += DEB_INSTALL
    elif family == 'rpm':
        script += RPM_POLICY
        key_ids = _rpm_short_key_ids(provenance_entries) if verified else []
        if key_ids:
            script += RPM_KEYS.replace('@KEYS@', ' '.join(key_ids)).replace('@SUB@', sub)
        script += RPM_INSTALL
    else:
        if not verified:
            script += ARCH_UNSIGNED
        script += ARCH_INSTALL
    script += '\n'.join(['', preflight + ' --post', *checks, ''])
    path = output / 'install-offline.sh'
    path.write_text(script, encoding='utf-8', newline='\n')
    core.make_executable(path)
