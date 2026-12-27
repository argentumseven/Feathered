"""Offline receiver checks. Standard library only; no network or shell evaluation.

    receiver-preflight.py CONTRACT                 before anything is installed
    receiver-preflight.py CONTRACT --install-args  what to ask the package manager for
    receiver-preflight.py CONTRACT --post          after the install

By default a bundle installs what was asked for and leaves the choice of
dependencies to the target's own package manager. FEATHERED_EXACT_PLAN=1 forces
every bundled package to its exact bundled version instead.

This runs on the target with whatever Python it has. Enterprise Linux 8 has 3.6,
which rejects newer syntax and even "from __future__ import annotations".
"""
import json
import os
import platform
from pathlib import Path
import re
import subprocess
import sys

EXACT_PLAN_SWITCH = 'FEATHERED_EXACT_PLAN'


def query(argv):
    return subprocess.run(argv, check=True, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, universal_newlines=True).stdout


def installed(family):
    rows = {}
    if family == 'deb':
        for line in query(['dpkg-query', '-W', '-f=${db:Status-Abbrev}\t${Package}\t${Version}\t${Architecture}\n']).splitlines():
            status, name, version, arch = line.split('\t')
            if status[:2] in {'ii', 'hi'}:
                rows[(name, arch)] = version
    elif family == 'rpm':
        for line in query(['rpm', '-qa', '--qf', '%{NAME}\t%{EPOCHNUM}\t%{VERSION}-%{RELEASE}\t%{ARCH}\n']).splitlines():
            name, epoch, version, arch = line.split('\t')
            version = (epoch + ':' if epoch not in {'0', '(none)', ''} else '') + version
            rows.setdefault((name, arch), set()).add(version)
    elif family == 'arch':
        for line in query(['pacman', '-Q']).splitlines():
            name, version = line.split()
            rows[(name, '')] = version
    else:
        raise RuntimeError('Unknown installation contract family')
    return rows


# ---------------------------------------------------------------------------
# Target identity: architecture and release
# ---------------------------------------------------------------------------
# Debian-family architecture names differ from the kernel's machine names, and
# several are not one-to-one (armel userland runs on armv5-armv7 kernels; a
# 32-bit armhf userland on a 64-bit kernel reports aarch64). For deb targets the
# authoritative answer is therefore dpkg's own native architecture; the machine
# table is only the fallback for hosts that have no dpkg.
DEB_ARCH_MACHINES = {
    'amd64': {'x86_64'},
    'arm64': {'aarch64'},
    'i386': {'i386', 'i486', 'i586', 'i686'},
    'armhf': {'armv7l', 'armv8l'},
    'armel': {'armv5tel', 'armv5tejl', 'armv6l', 'armv7l'},
    'ppc64el': {'ppc64le'},
    'riscv64': {'riscv64'},
    's390x': {'s390x'},
}


def native_arch(family, machine=None):
    """(value, kind): dpkg's architecture for deb targets, else the kernel machine."""
    if machine is not None:
        return machine, 'machine'
    if family == 'deb':
        try:
            value = query(['dpkg', '--print-architecture']).strip()
        except (OSError, subprocess.CalledProcessError):
            value = ''
        if value:
            return value, 'dpkg'
    return platform.machine(), 'machine'


def arch_matches(expected, observed, kind):
    if kind == 'dpkg':
        return expected == observed
    return observed == expected or observed in DEB_ARCH_MACHINES.get(expected, set())


# os-release ID for each built-in profile. Custom repository profiles have no
# distribution identity to check.
PROFILE_OS_IDS = {
    'rhel': 'rhel', 'rocky': 'rocky', 'alma': 'almalinux', 'centos-stream': 'centos',
    'fedora': 'fedora', 'photon': 'photon', 'ubuntu': 'ubuntu', 'debian': 'debian',
    'devuan': 'devuan', 'arch': 'arch', 'artix': 'artix',
}
# How many leading version components identify one release. Enterprise Linux
# minor releases share a major stream; Ubuntu's identity is YY.MM.
RELEASE_COMPONENTS = {
    'rhel': 1, 'rocky': 1, 'alma': 1, 'centos-stream': 1, 'photon': 1,
    'fedora': 1, 'debian': 1, 'devuan': 1, 'ubuntu': 2,
}
# Moving targets whose os-release carries no stable release identity.
UNVERSIONED_RELEASES = {'', 'rolling', 'custom', 'testing', 'unstable', 'sid'}


def read_os_release(path=Path('/etc/os-release')):
    import shlex
    release = {}
    if path.is_file():
        for line in path.read_text().splitlines():
            if '=' in line and not line.startswith('#'):
                key, value = line.split('=', 1)
                parsed = shlex.split(value)
                release[key.lower()] = parsed[0] if parsed else ''
    return release


def _version_key(value, components):
    digits = re.findall(r'\d+', value or '')
    return tuple(digits[:components]) if len(digits) >= components else None


def check_target_release(contract, os_release):
    """Refuse a bundle built for a different distribution or release.

    The inventory-based check in main() only runs when a target inventory was
    captured, and inventory is optional. Without this, a bundle built for one
    release installs on another: APT or DNF then upgrades core libraries as
    dependencies of the requested packages, leaving a system that mixes two
    releases. That is an unsupported partial release upgrade, and it is hard to
    undo. Release upgrades belong to the vendor's own tooling.
    """
    target = contract.get('target') or {}
    profile = target.get('profile', '')
    expected_id = PROFILE_OS_IDS.get(profile)
    if not expected_id:
        return  # older contract, custom repositories, or unknown profile
    if not os_release:
        raise RuntimeError('Cannot read /etc/os-release to confirm this is a '
                           f"{target.get('distribution') or profile} target")
    actual_id = os_release.get('id', '')
    if actual_id != expected_id:
        raise RuntimeError(
            f"This bundle was built for {target.get('distribution') or profile} "
            f"(os-release ID {expected_id!r}) but this system reports ID {actual_id!r}. "
            'Rebuild the bundle for this distribution.')
    release = str(target.get('release', '')).strip()
    codename = str(target.get('codename', '')).strip().lower()
    if release.lower() in UNVERSIONED_RELEASES:
        return
    actual_codename = os_release.get('version_codename', '').lower()
    if profile in {'debian', 'devuan', 'ubuntu'} and codename and actual_codename \
            and codename not in UNVERSIONED_RELEASES and not codename[:1].isdigit():
        if codename != actual_codename:
            raise RuntimeError(
                f"This bundle was built for {target.get('distribution')} {release} ({codename}) "
                f"but this system is {actual_codename}. Installing it would mix two releases; "
                "rebuild the bundle for this release, or use the vendor's release-upgrade "
                'procedure against a mirrored repository.')
        return
    components = RELEASE_COMPONENTS.get(profile)
    if components is None:
        return
    wanted = _version_key(release, components)
    have = _version_key(os_release.get('version_id', ''), components)
    if wanted is None or have is None:
        return  # nothing comparable on one side; the native solver still decides
    if wanted != have:
        raise RuntimeError(
            f"This bundle was built for {target.get('distribution')} {release} but this "
            f"system reports version {os_release.get('version_id')}. Installing it would mix "
            "two releases; rebuild the bundle for this release, or use the vendor's "
            'release-upgrade procedure against a mirrored repository.')


# ---------------------------------------------------------------------------
# Version comparison
# ---------------------------------------------------------------------------
def _rpm_segment_compare(a, b):
    """rpm's rpmvercmp(), including the '~' and '^' rules."""
    while a or b:
        a, b = re.sub(r'^[^A-Za-z0-9~^]+', '', a), re.sub(r'^[^A-Za-z0-9~^]+', '', b)
        if a.startswith('~') or b.startswith('~'):
            if not a.startswith('~'):
                return 1
            if not b.startswith('~'):
                return -1
            a, b = a[1:], b[1:]
            continue
        if a.startswith('^') or b.startswith('^'):
            if not a:
                return -1
            if not b:
                return 1
            if not a.startswith('^'):
                return 1
            if not b.startswith('^'):
                return -1
            a, b = a[1:], b[1:]
            continue
        if not a or not b:
            break
        kind = r'^[0-9]+' if a[0].isdigit() else r'^[A-Za-z]+'
        left, right = re.match(kind, a), re.match(kind, b)
        if right is None:
            # Different kinds of segment: a number is newer than letters.
            return 1 if a[0].isdigit() else -1
        x, y = left.group(), right.group()
        a, b = a[len(x):], b[len(y):]
        if x[0].isdigit():
            x, y = x.lstrip('0'), y.lstrip('0')
            if len(x) != len(y):
                return 1 if len(x) > len(y) else -1
        if x != y:
            return 1 if x > y else -1
    return (a > '') - (b > '')


def _rpm_evr(value):
    epoch, colon, rest = value.partition(':')
    if not colon:
        epoch, rest = '0', value
    version, _dash, release = rest.rpartition('-')
    return int(epoch or 0), version, release


def compare_versions(family, a, b):
    """-1, 0 or 1. The target's own tool decides wherever it offers one."""
    if a == b:
        return 0
    if family == 'rpm':
        (ea, va, ra), (eb, vb, rb) = _rpm_evr(a), _rpm_evr(b)
        if ea != eb:
            return 1 if ea > eb else -1
        return _rpm_segment_compare(va, vb) or _rpm_segment_compare(ra, rb)
    if family == 'deb':
        for operator, answer in (('gt', 1), ('lt', -1)):
            code = subprocess.run(['dpkg', '--compare-versions', a, operator, b]).returncode
            if code == 0:
                return answer
            if code != 1:
                raise RuntimeError(f'dpkg could not compare versions {a!r} and {b!r}')
        return 0
    return int(query(['vercmp', a, b]).strip())


# ---------------------------------------------------------------------------
# Installed state against the contract
# ---------------------------------------------------------------------------
def _installed_versions(family, package, actual, expected_arch=''):
    """Installed versions of this package on the architecture it was built for.

    An architecture-independent package can become architecture-specific, or the
    reverse, between versions. Those are the same package to the package
    manager, so look for both.
    """
    name = package['name']
    if family == 'arch':
        keys = [(name, '')]
    else:
        keys = list(dict.fromkeys(
            (name, arch) for arch in (package['architecture'], 'all', 'noarch', expected_arch) if arch))
    found = []
    for key in keys:
        value = actual.get(key)
        if isinstance(value, (set, frozenset, list, tuple)):
            found.extend(sorted(value))
        elif value is not None:
            found.append(value)
    return found


def _identity_present(family, package, actual):
    value = actual.get((package['name'], '' if family == 'arch' else package['architecture']))
    if isinstance(value, (set, frozenset, list, tuple)):
        return package['version'] in value
    return value == package['version']


def root_satisfied(contract, package, actual):
    """Whether a requested package is already here.

    A package asked for without a version is satisfied by the bundled version or
    anything newer, so an up-to-date target is never downgraded. A version the
    operator pinned is satisfied by that version alone.
    """
    family = contract['family']
    versions = _installed_versions(family, package, actual, contract.get('target', {}).get('arch', ''))
    if package['version'] in versions:
        return True
    if package.get('pinned'):
        return False
    return any(compare_versions(family, version, package['version']) > 0 for version in versions)


def install_arguments(contract, actual, exact=False, plan=()):
    """(arguments, notes): what still has to be requested from the package manager."""
    if exact:
        return list(plan), []
    arguments, notes = [], []
    for package in contract['roots']:
        if not root_satisfied(contract, package, actual):
            if package['argument'] not in arguments:
                arguments.append(package['argument'])
            continue
        versions = _installed_versions(
            contract['family'], package, actual, contract.get('target', {}).get('arch', ''))
        if package['version'] in versions:
            notes.append(f"{package['name']} {package['version']} is already installed.")
        else:
            notes.append(f"{package['name']} {versions[-1]} is already installed and newer than "
                         f"the bundled {package['version']}; leaving it as it is.")
    return arguments, notes


def validate(contract, actual, post=False, machine=None, exact=False):
    """Raise when the bundle cannot or did not install. Returns advisory notes."""
    family = contract['family']
    expected_arch = contract.get('target', {}).get('arch', '')
    if expected_arch:
        observed, kind = native_arch(family, machine)
        if not arch_matches(expected_arch, observed, kind):
            raise RuntimeError(
                f'Target architecture differs from this bundle ({expected_arch} bundle, '
                f'{observed} receiver); rebuild for this receiver')
    if post:
        if exact:
            for package in contract['selected']:
                if not _identity_present(family, package, actual):
                    raise RuntimeError(
                        'Resolved transaction was not installed exactly: '
                        f"{package['package_id']}. Capture this target and rebuild, "
                        'or install the baseline first.')
        else:
            missing = [package['package_id'] for package in contract.get('roots', [])
                       if not root_satisfied(contract, package, actual)]
            if missing:
                raise RuntimeError('The package manager finished, but these requested packages are '
                                   'not installed: ' + ', '.join(missing))
        return []

    # Packages a differential bundle left out because the baseline bundle
    # carried them. The package manager reports a missing one by itself if this
    # install turns out to need it, so only a requested package is fatal here.
    omitted = [package for package in contract.get('baseline_required', [])
               if not _identity_present(family, package, actual)]
    requested = {package['package_id'] for package in contract.get('roots', [])}
    for package in omitted:
        if exact or (package['package_id'] in requested
                     and not _installed_versions(family, package, actual, expected_arch)):
            raise RuntimeError(
                'Required baseline package identity is not present exactly: '
                f"{package['package_id']}. This differential bundle was built against the "
                'captured installed identity of that package and omits it; recapture the '
                'target or install that baseline first.')
    notes = []
    if omitted:
        names = ', '.join(package['name'] for package in omitted[:5])
        notes.append(
            f'This differential bundle leaves out {len(omitted)} package(s) that are missing here or '
            f"installed at another version ({names}{', ...' if len(omitted) > 5 else ''}). That is "
            'fine unless the install reports missing dependencies; if it does, install the baseline '
            'bundle first, or build a full bundle.')
    if family == 'arch' and contract.get("arch_full_upgrade"):
        snapshot = contract.get('inventory')
        if snapshot is None:
            raise RuntimeError('This Arch bundle declares a captured full-upgrade plan but does not contain its inventory snapshot.')
        if {k[0]: v for k, v in actual.items()} != snapshot:
            raise RuntimeError('Arch installed state changed since capture. Re-collect the inventory and rebuild the full upgrade plan.')
    return notes


def unapplied_updates(contract, actual):
    """Bundled packages that are newer than the copy this target still runs."""
    family, arch = contract['family'], contract.get('target', {}).get('arch', '')
    rows = []
    for package in contract.get('selected', []):
        versions = _installed_versions(family, package, actual, arch)
        if versions and all(compare_versions(family, version, package['version']) < 0 for version in versions):
            rows.append(package['name'])
    return rows


def main():
    path = Path(sys.argv[1])
    contract = json.loads(path.read_text(encoding='utf-8'))
    if contract.get('schema') not in (1, 2):
        raise RuntimeError('Unsupported installation contract')
    import configparser
    exact = os.environ.get(EXACT_PLAN_SWITCH) == '1'
    if '--install-args' in sys.argv[2:]:
        # stdout is read by install-offline.sh, one argument per line.
        plan = (path.parent / 'TRANSACTION-ARGS.txt').read_text(encoding='utf-8').splitlines() if exact else ()
        arguments, notes = install_arguments(
            contract, installed(contract['family']), exact, [row for row in plan if row.strip()])
        for note in notes:
            print(note, file=sys.stderr)
        print('\n'.join(arguments))
        return
    release = read_os_release()
    if '--post' not in sys.argv[2:]:
        if os.environ.get('FEATHERED_ALLOW_RELEASE_MISMATCH') == '1':
            print('WARNING: FEATHERED_ALLOW_RELEASE_MISMATCH=1 set; target release check skipped.',
                  file=sys.stderr)
        else:
            try:
                check_target_release(contract, release)
            except RuntimeError as exc:
                raise RuntimeError(f'{exc} (Override only if you are certain: '
                                   'FEATHERED_ALLOW_RELEASE_MISMATCH=1.)') from None
    captured = contract.get('captured_target', {})
    for key in ['id', 'version_id', 'platform_id']:
        expected = captured.get(key)
        if expected and expected != 'unknown' and release.get(key) != expected:
            raise RuntimeError(f'Target {key} differs from the captured inventory; rebuild for this receiver')
    if contract.get('module_states') is not None:
        states = {}
        for path in sorted(Path('/etc/dnf/modules.d').glob('*.module')):
            parser = configparser.ConfigParser(interpolation=None); parser.read(path)
            for section in parser.sections():
                states[section] = dict(parser[section])
        if states != json.loads(contract['module_states']):
            raise RuntimeError('Module state differs from the captured inventory; rebuild for the active streams')
    post = '--post' in sys.argv[2:]
    actual = installed(contract['family'])
    for note in validate(contract, actual, post=post, exact=exact):
        print('NOTE: ' + note, file=sys.stderr)
    if not post:
        print('Target installation contract checked.')
        return
    arch = contract.get('target', {}).get('arch', '')
    rows = [f"{package['name']} {_installed_versions(contract['family'], package, actual, arch)[-1]}"
            for package in contract.get('roots', [])]
    print('Installed: ' + ', '.join(rows[:12]) + (f' and {len(rows) - 12} more' if len(rows) > 12 else ''))
    behind = unapplied_updates(contract, actual)
    if behind:
        print(f'{len(behind)} other package(s) in this bundle are newer than the installed copies and '
              'were not needed for this install, so they were left alone.')


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.CalledProcessError) as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        sys.exit(1)
