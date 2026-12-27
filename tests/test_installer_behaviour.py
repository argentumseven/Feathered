"""What install-offline.sh asks the target's package manager to do.

The installer used to force every package of the resolved plan to its exact
bundled version. A real server already has most of those packages, so that
upgraded one half of tightly coupled sets (systemd without systemd-udev, bash
without its extensions) and the native solver refused the whole install. It now
asks for what the operator asked for and lets the package manager choose the
rest from the bundle.

These tests run the emitted script under bash against stand-in package managers
that record how they were called and update a small installed-package table.
"""
from __future__ import annotations

import ast
import hashlib
import json
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import apt_core
import arch_core
import core
import provenance
import receiver_preflight
from core import BuildOptions, Package, Reporter, RepoSpec
from tests.test_installer_paths import BASH

needs_bash = pytest.mark.skipif(BASH is None or os.name == "nt", reason="GNU bash is required")
FAMILIES = ("rpm", "deb", "arch")


def _packages(root: Path, family: str, rows):
    """Selected packages for ``rows`` of (name, version); payloads are fakes."""
    built = []
    formats = {"rpm": "rpm", "deb": "apt", "arch": "arch"}
    repo = RepoSpec("Local", root.as_uri() + "/", repo_format=formats[family])
    for name, version in rows:
        suffix = {"rpm": ".rpm", "deb": ".deb", "arch": "-x86_64.pkg.tar.zst"}[family]
        payload = root / f"{name}-{version.replace(':', '_')}{suffix}"
        payload.write_bytes(f"{name} {version}".encode())
        digest = hashlib.sha256(payload.read_bytes()).hexdigest()
        if family == "rpm":
            epoch, _, rest = version.rpartition(":")
            ver, _, rel = rest.partition("-")
            package = Package(name, "x86_64", epoch or "0", ver, rel, payload.name, "sha256", digest,
                              repo, size=payload.stat().st_size)
        elif family == "deb":
            package = apt_core.DebPackage(name, "amd64", version, payload.name, "sha256", digest, repo,
                                          size=payload.stat().st_size)
        else:
            package = arch_core.ArchPackage(
                name=name, arch="x86_64", version=version, location=payload.name, checksum_type="sha256",
                checksum=digest, repo=repo, digests={"sha256": digest}, size=payload.stat().st_size)
            package.provides = [arch_core.ArchRelation(name, "=", version, "provides")]
        built.append(package)
    return built


def _bundle(root: Path, family: str, roots=(("app", "2-1"),), extras=(("lib", "5-1"),),
            options=None, pins=()) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    wanted, others = _packages(root, family, roots), _packages(root, family, extras)
    backend, kind = {
        "rpm": (core, core.ResolutionResult), "deb": (apt_core, apt_core.DebResolutionResult),
        "arch": (arch_core, arch_core.ArchResolutionResult)}[family]
    result = kind(wanted + others, [], wanted)
    result.root_contract = [SimpleNamespace(name=name, version=version if name in pins else None)
                            for name, version in roots]
    out = root / "bundle"
    backend.write_bundle(result, out, options or BuildOptions(retries=1), Reporter(), {"workload": "t"})
    return out


STUBS = {
    "id": 'echo "${FAKE_UID:-1000}"',
    "sudo": 'echo "sudo $*" >>"$LOG"; exec "$@"',
    # Records the cleanup instead of doing it; TMPDIR is inside pytest's folder.
    "rm": 'echo "rm $*" >>"$LOG"; exit "${FAKE_RM_STATUS:-0}"',
    "dpkg-query": 'cat "$STATE"',
    "rpm": '''case "$*" in
  "-q gpg-pubkey"*) [ -n "${FAKE_KEYS:-}" ] || { echo "package gpg-pubkey is not installed"; exit 1; }
     printf ' %s' $FAKE_KEYS;;
  *) cat "$STATE";;
esac''',
    "apt-get": '''echo "apt-get $*" >>"$LOG"
case "$*" in
  *indextargets*) echo "Created-By: Packages";;
  *" install "*) [ -z "${FAIL_SOLVE:-}" ] || { echo "Unable to correct problems" >&2; exit 100; }
     case "$*" in *--simulate*) ;; *) cat "$AFTER" >"$STATE";; esac;;
esac''',
    "dnf": '''echo "dnf $*" >>"$LOG"
for a in "$@"; do case "$a" in --setopt=reposdir=*) cat "${a#--setopt=reposdir=}/feathered.repo" >>"$LOG";; esac; done
[ -z "${FAIL_SOLVE:-}" ] || { echo "nothing provides lib" >&2; exit 1; }
cat "$AFTER" >"$STATE"''',
    "pacman": '''if [ "$1" = -Q ]; then cat "$STATE"; exit; fi
echo "pacman $*" >>"$LOG"; cat "$2" >>"$LOG"
[ -z "${FAIL_SOLVE:-}" ] || { echo "unable to satisfy dependency" >&2; exit 1; }
cat "$AFTER" >"$STATE"''',
}
COMPARE = '''#!{python}
import sys
sys.path.insert(0, {root!r})
from {module} import {function} as compare
{body}
'''
FORMATS = {
    "deb": "ii \t{name}\t{version}\tamd64\n",
    "rpm": "{name}\t{epoch}\t{version}\tx86_64\n",
    "arch": "{name} {version}\n",
}


def _state(family, rows):
    out = ""
    for name, version in rows:
        epoch, _, rest = version.rpartition(":")
        if family == "rpm":
            out += FORMATS[family].format(name=name, epoch=epoch or "0", version=rest)
        else:
            out += FORMATS[family].format(name=name, version=version)
    return out


def _install(bundle: Path, tmp_path: Path, family: str, before, after=(("app", "2-1"), ("lib", "5-1")),
             without=(), **env):
    """Run the installer; return (process, lines the package managers logged)."""
    fake = tmp_path / "bin"
    fake.mkdir(exist_ok=True)
    for name, body in STUBS.items():
        path = fake / name
        path.unlink(missing_ok=True)
        if name not in without:
            path.write_text("#!" + str(BASH) + "\n" + body + "\n")
            path.chmod(0o755)
    for name, module, function, body in (
            ("dpkg", "apt_core", "compare_deb_versions",
             "if sys.argv[1] == '--print-architecture':\n    print('amd64'); sys.exit()\n"
             "_, a, op, b = sys.argv[1:]\n"
             "sys.exit(0 if {'gt': compare(a, b) > 0, 'lt': compare(a, b) < 0}[op] else 1)"),
            ("vercmp", "arch_core", "compare_versions", "print(compare(sys.argv[1], sys.argv[2]))")):
        path = fake / name
        path.write_text(COMPARE.format(python=sys.executable, root=str(ROOT), module=module,
                                       function=function, body=body))
        path.chmod(0o755)
    log, state, target = tmp_path / "calls.log", tmp_path / "state", tmp_path / "after"
    log.write_text("")
    state.write_text(_state(family, before))
    target.write_text(_state(family, after))
    clean = {key: value for key, value in os.environ.items() if not key.startswith("FEATHERED_")}
    # Only these directories: a real package manager or sudo on the test host
    # must never be reachable, so link the few plain tools the script needs.
    tools = tmp_path / "tools"
    tools.mkdir(exist_ok=True)
    for name in ("python3", "sed", "sha256sum", "mktemp", "mkdir", "chmod", "cat", "dirname", "awk", "grep"):
        link = tools / name
        if name not in without and not link.exists():
            link.symlink_to(sys.executable if name == "python3" else shutil.which(name))
    clean.update(PATH=f"{fake}:{tools}", LOG=str(log), STATE=str(state), AFTER=str(target),
                 TMPDIR=str(tmp_path), **env)
    proc = subprocess.run([str(BASH), str(bundle / "install-offline.sh")], capture_output=True, text=True,
                          env=clean, timeout=60)
    return proc, log.read_text().splitlines()


def _requested(calls, family):
    """Packages named in the last real install command."""
    command = {"rpm": "dnf ", "deb": "apt-get ", "arch": "pacman "}[family]
    verb = {"rpm": " install", "deb": " install", "arch": " -Syyu"}[family]
    lines = [line for line in calls if line.startswith(command) and verb in line and "--simulate" not in line]
    assert len(lines) == 1, calls
    return lines[0].split(verb, 1)[1].split()


ARGUMENTS = {"rpm": {"app": "app-2-1.x86_64", "lib": "lib-5-1.x86_64"},
             "deb": {"app": "app:amd64=2-1", "lib": "lib:amd64=5-1"},
             "arch": {"app": "app=2-1", "lib": "lib=5-1"}}


# --------------------------------------------------------------------------
# What is requested
# --------------------------------------------------------------------------

@needs_bash
@pytest.mark.parametrize("family", FAMILIES)
def test_only_the_requested_packages_are_forced(tmp_path, family):
    """An older dependency already on the server is the solver's business."""
    bundle = _bundle(tmp_path / "b", family)
    proc, calls = _install(bundle, tmp_path, family, [("lib", "4-1")], [("app", "2-1"), ("lib", "4-1")])
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert _requested(calls, family) == [ARGUMENTS[family]["app"]]
    assert "Installed: app 2-1" in proc.stdout
    assert "1 other package(s) in this bundle are newer" in proc.stdout


@needs_bash
@pytest.mark.parametrize("family", FAMILIES)
def test_the_whole_plan_is_still_available_on_request(tmp_path, family):
    bundle = _bundle(tmp_path / "b", family)
    proc, calls = _install(bundle, tmp_path, family, [("lib", "4-1")], FEATHERED_EXACT_PLAN="1")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert sorted(_requested(calls, family)) == sorted(ARGUMENTS[family].values())
    # Exact means exact: leaving the older library behind is a failure here.
    proc, _ = _install(bundle, tmp_path, family, [], [("app", "2-1"), ("lib", "4-1")],
                       FEATHERED_EXACT_PLAN="1")
    assert proc.returncode == 1
    assert "not installed exactly" in proc.stderr


@needs_bash
@pytest.mark.parametrize("family", FAMILIES)
@pytest.mark.parametrize("version,note", [("2-1", "app 2-1 is already installed."),
                                          ("10-1", "app 10-1 is already installed and newer than the bundled 2-1")])
def test_a_target_that_already_has_it_is_not_downgraded(tmp_path, family, version, note):
    bundle = _bundle(tmp_path / "b", family)
    proc, calls = _install(bundle, tmp_path, family, [("app", version)], [("app", version)])
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert note in proc.stderr
    if family == "arch":
        # Arch-family installs are full upgrades, so there is still a transaction.
        assert _requested(calls, family) == []
    else:
        assert "Nothing to do" in proc.stdout
        assert not [line for line in calls if "install" in line]


@needs_bash
@pytest.mark.parametrize("family", FAMILIES)
def test_a_pinned_version_is_requested_over_a_newer_one(tmp_path, family):
    bundle = _bundle(tmp_path / "b", family, pins=("app",))
    proc, calls = _install(bundle, tmp_path, family, [("app", "3-1")])
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert _requested(calls, family) == [ARGUMENTS[family]["app"]]


@needs_bash
@pytest.mark.parametrize("family", FAMILIES)
def test_a_missing_package_after_a_successful_run_is_reported(tmp_path, family):
    """A package manager that exits 0 without installing is not a success."""
    bundle = _bundle(tmp_path / "b", family)
    proc, _ = _install(bundle, tmp_path, family, [], [("lib", "5-1")])
    assert proc.returncode == 1
    assert "these requested packages are not installed" in proc.stderr


@needs_bash
@pytest.mark.parametrize("family", FAMILIES)
def test_a_refused_transaction_says_what_to_do_next(tmp_path, family):
    bundle = _bundle(tmp_path / "b", family)
    proc, calls = _install(bundle, tmp_path, family, [], FAIL_SOLVE="1")
    assert proc.returncode == 1
    assert "target_inventory.sh" in proc.stderr and "build the bundle again" in proc.stderr
    if family == "deb":
        assert not [line for line in calls if " install " in line and "--simulate" not in line], (
            "APT must not start an install its own simulation refused")


# --------------------------------------------------------------------------
# Running it: root, sudo, and folders only one user can enter
# --------------------------------------------------------------------------

@needs_bash
@pytest.mark.parametrize("family", FAMILIES)
def test_root_does_not_need_sudo(tmp_path, family):
    bundle = _bundle(tmp_path / "b", family)
    proc, calls = _install(bundle, tmp_path, family, [], without=("sudo",), FAKE_UID="0")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert _requested(calls, family) == [ARGUMENTS[family]["app"]]


@needs_bash
def test_a_user_without_sudo_is_told_before_anything_runs(tmp_path):
    bundle = _bundle(tmp_path / "b", "deb")
    proc, calls = _install(bundle, tmp_path, "deb", [], without=("sudo",))
    assert proc.returncode == 1 and "Run this as root" in proc.stderr
    assert calls == []


@needs_bash
@pytest.mark.parametrize("family", FAMILIES)
def test_a_failed_cleanup_does_not_fail_a_finished_install(tmp_path, family):
    bundle = _bundle(tmp_path / "b", family)
    proc, calls = _install(bundle, tmp_path, family, [], FAKE_RM_STATUS="1")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert any(line.startswith("rm -") for line in calls)
    if family == "rpm":
        # DNF ran through sudo, so its cache can only be removed through sudo.
        assert any(line.startswith("sudo rm -rf ") for line in calls)


@needs_bash
def test_apt_reads_the_bundle_as_root(tmp_path):
    """_apt cannot enter /home/<user> or a USB drive mounted for one user."""
    bundle = _bundle(tmp_path / "b", "deb")
    _, calls = _install(bundle, tmp_path, "deb", [])
    commands = [line for line in calls if line.startswith("apt-get ")]
    assert commands and all("-o APT::Sandbox::User=root" in line for line in commands)


@needs_bash
@pytest.mark.parametrize("present", [True, False])
def test_enterprise_linux_8_uses_the_python_dnf_runs_on(tmp_path, present):
    """RHEL 8 and its rebuilds ship Python only as /usr/libexec/platform-python."""
    bundle = _bundle(tmp_path / "b", "rpm")
    script = bundle / "install-offline.sh"
    system_python = tmp_path / "platform-python"
    if present:
        system_python.symlink_to(sys.executable)
    text = script.read_text()
    assert text.count("/usr/libexec/platform-python") == 2
    script.write_text(text.replace("/usr/libexec/platform-python", str(system_python)))
    proc, calls = _install(bundle, tmp_path, "rpm", [], without=("python3",))
    if present:
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert _requested(calls, "rpm") == [ARGUMENTS["rpm"]["app"]]
    else:
        assert proc.returncode == 1 and "python3 is required" in proc.stderr


def test_the_preflight_runs_on_python_3_6():
    source = (ROOT / "receiver_preflight.py").read_text(encoding="utf-8")
    tree = ast.parse(source, feature_version=(3, 6))
    imports = {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
    assert "__future__" not in imports, "3.6 has no postponed annotations"
    keywords = {node.arg for node in ast.walk(tree) if isinstance(node, ast.keyword)}
    assert not keywords & {"text", "capture_output"}, "subprocess gained these in 3.7"


# --------------------------------------------------------------------------
# Signatures are checked when asked for
# --------------------------------------------------------------------------

@needs_bash
@pytest.mark.parametrize("family,relaxed", [("rpm", "gpgcheck=0"), ("arch", "SigLevel = Never"), ("deb", None)])
def test_signature_checks_are_opt_in(tmp_path, family, relaxed):
    bundle = _bundle(tmp_path / "b", family)
    proc, calls = _install(bundle, tmp_path, family, [])
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "FEATHERED_REQUIRE_SIGNED=1" in proc.stdout, "the option must be discoverable"
    if relaxed:
        assert relaxed in calls


@needs_bash
@pytest.mark.parametrize("family", ("deb", "arch"))
def test_requiring_signatures_refuses_a_bundle_without_them(tmp_path, family):
    bundle = _bundle(tmp_path / "b", family)
    proc, calls = _install(bundle, tmp_path, family, [], FEATHERED_REQUIRE_SIGNED="1")
    assert proc.returncode == 1 and "signatures are required" in proc.stderr
    assert not [line for line in calls if "install" in line or "-Syyu" in line]
    if family == "deb":
        assert "debs/provenance.json" in proc.stderr and (bundle / "debs/provenance.json").is_file()


@needs_bash
def test_requiring_signatures_turns_on_rpm_checking(tmp_path):
    bundle = _bundle(tmp_path / "b", "rpm")
    proc, calls = _install(bundle, tmp_path, "rpm", [], FEATHERED_REQUIRE_SIGNED="1", FAKE_KEYS="350d275d")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "gpgcheck=1" in calls and "localpkg_gpgcheck=1" in calls
    # DNF answers a machine without any keys with its whole repository config.
    proc, calls = _install(bundle, tmp_path, "rpm", [], FEATHERED_REQUIRE_SIGNED="1")
    assert proc.returncode == 1 and "no vendor signing keys are imported" in proc.stderr
    assert not [line for line in calls if line.startswith("dnf ")]


@needs_bash
@pytest.mark.parametrize("env,hint", [({"FEATHERED_REQUIRE_SIGNED": "1", "FAKE_KEYS": "350d275d"}, "vendor's key"),
                                      ({"FEATHERED_EXACT_PLAN": "1"}, "Without it")])
def test_a_refusal_under_a_strict_switch_mentions_the_switch(tmp_path, env, hint):
    bundle = _bundle(tmp_path / "b", "rpm")
    proc, _ = _install(bundle, tmp_path, "rpm", [], FAIL_SOLVE="1", **env)
    assert proc.returncode == 1 and hint in proc.stderr
    proc, _ = _install(bundle, tmp_path, "rpm", [], FAIL_SOLVE="1")
    assert hint not in proc.stderr


@needs_bash
@pytest.mark.parametrize("env,refused", [({}, True), ({"FEATHERED_ALLOW_UNSIGNED": "1"}, False),
                                         ({"FEATHERED_REQUIRE_SIGNED": "0"}, False)])
def test_a_build_that_required_signatures_keeps_requiring_them(tmp_path, monkeypatch, env, refused):
    """The operator opted in at build time, so the installer follows suit."""
    keyring = tmp_path / "vendor.gpg"
    keyring.write_bytes(b"not-a-real-keyring")
    monkeypatch.setattr(provenance, "verify_rpm_package", lambda path, ring, reporter: {
        "key_id": "FD431D51B4B5F9B4", "signer": "Fixture", "algorithm": "RSA"})
    bundle = _bundle(tmp_path / "b", "rpm", options=BuildOptions(
        retries=1, vendor_keyring=str(keyring), require_vendor_signatures=True))
    proc, calls = _install(bundle, tmp_path, "rpm", [], FAKE_KEYS="350d275d", **env)
    assert (proc.returncode != 0) is refused, proc.stdout + proc.stderr
    if refused:
        assert "b4b5f9b4" in proc.stderr and "rpms/VENDOR-SIGNING-KEYS.txt" in proc.stderr
        assert (bundle / "rpms/VENDOR-SIGNING-KEYS.txt").is_file()
        # RPM 4 names an imported key by its short ID, RPM 6 by its fingerprint.
        for imported in ("350d275d b4b5f9b4", "36f612dcf27f7d1a48a835e4dbfcf71cb4b5f9b4"):
            proc, calls = _install(bundle, tmp_path, "rpm", [], FAKE_KEYS=imported)
            assert proc.returncode == 0 and "gpgcheck=1" in calls, proc.stdout + proc.stderr


# --------------------------------------------------------------------------
# Differential bundles
# --------------------------------------------------------------------------

def _contract(**extra):
    row = {"name": "app", "version": "2", "architecture": "amd64", "package_id": "app_2_amd64",
           "pinned": False, "argument": "app:amd64=2"}
    lib = {"name": "lib", "version": "5", "architecture": "amd64", "package_id": "lib_5_amd64"}
    return {"family": "deb", "target": {"arch": "amd64"}, "roots": [row], "selected": [row, lib],
            "baseline_required": [lib], **extra}


def test_a_target_that_kept_older_dependencies_can_take_the_next_differential():
    """The baseline install left them alone, so the update must not insist on them."""
    notes = receiver_preflight.validate(_contract(), {("app", "amd64"): "1", ("lib", "amd64"): "4"},
                                        machine="x86_64")
    assert len(notes) == 1 and "lib" in notes[0] and "baseline bundle" in notes[0]
    assert receiver_preflight.validate(_contract(), {("lib", "amd64"): "5"}, machine="x86_64") == []


def test_a_requested_package_the_differential_left_out_must_be_there():
    contract = _contract()
    contract["baseline_required"] = contract["roots"]
    with pytest.raises(RuntimeError, match="install that baseline first"):
        receiver_preflight.validate(contract, {}, machine="x86_64")
    # Present at another version: the package manager decides what follows.
    receiver_preflight.validate(contract, {("app", "amd64"): "3"}, machine="x86_64")


def test_the_exact_plan_still_needs_the_exact_baseline():
    with pytest.raises(RuntimeError, match="identity is not present exactly"):
        receiver_preflight.validate(_contract(), {("lib", "amd64"): "4"}, machine="x86_64", exact=True)


# --------------------------------------------------------------------------
# Installed-state comparison
# --------------------------------------------------------------------------

@pytest.mark.parametrize("newer,older", [
    ("1.10-1", "1.9-1"), ("1:1.0-1", "9.0-1"), ("2.0-1", "2.0~rc1-1"), ("2.0^git1-1", "2.0-1"),
    ("2.0.1-1", "2.0-1"), ("2.0^git1-1", "2.0~rc1-1"), ("1.0a-1", "1.0-1"), ("1.0.1-1", "1.0.a-1"),
    ("8.7p1-38.el9_4.4", "8.7p1-38.el9_4.1"), ("5.14.0-503.el9", "5.14.0-427.13.1.el9"),
    ("007-2", "7-1"), ("1.0-1.fc44", "1.0-1.fc43")])
def test_rpm_versions_are_ordered_as_rpm_orders_them(newer, older):
    """Checked against rpm.labelCompare on several thousand generated pairs."""
    assert receiver_preflight.compare_versions("rpm", newer, older) == 1
    assert receiver_preflight.compare_versions("rpm", older, newer) == -1


def test_rpm_versions_that_spell_the_same_thing_are_equal():
    for left, right in (("1.0-1", "1..0-1"), ("0:1.0-1", "1.0-1"), ("1.07-1", "1.7-1")):
        assert receiver_preflight.compare_versions("rpm", left, right) == 0


def test_a_package_that_changed_architecture_class_is_the_same_package():
    contract = _contract(family="rpm", target={"arch": "x86_64"})
    root = dict(contract["roots"][0], version="2-1", architecture="noarch")
    assert receiver_preflight.root_satisfied(contract, root, {("app", "x86_64"): {"3-1"}})
    assert not receiver_preflight.root_satisfied(contract, root, {("app", "i686"): {"3-1"}})


@pytest.mark.parametrize("family", FAMILIES)
def test_the_contract_records_what_was_pinned(tmp_path, family):
    bundle = _bundle(tmp_path / "b", family, roots=(("app", "2-1"), ("tool", "1-1")), pins=("tool",))
    contract = json.loads(next(bundle.rglob("INSTALLATION-CONTRACT.json")).read_text())
    assert [(row["name"], row["pinned"]) for row in contract["roots"]] == [("app", False), ("tool", True)]
    assert [row["argument"] for row in contract["roots"]] == contract["native_arguments"]


def test_bundle_paths_in_messages_are_quoted_for_the_shell(tmp_path):
    """Workload-supplied check commands are data, not shell."""
    root = tmp_path / "b"
    root.mkdir()
    package = _packages(root, "deb", [("app", "2-1")])[0]
    out = root / "bundle"
    apt_core.write_bundle(apt_core.DebResolutionResult([package], [], [package]), out, BuildOptions(retries=1),
                          Reporter(), {"workload": "t", "verification_commands": ["echo '$(touch pwned)'"]})
    script = (out / "install-offline.sh").read_text()
    assert script.count(shlex.quote("Suggested workload check: echo '$(touch pwned)'")) == 2
