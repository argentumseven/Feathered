"""Dependencies on files that RPM primary metadata leaves out."""
from __future__ import annotations

import gzip
import hashlib
import io
from pathlib import Path

import pytest

import core
import rpm_file_lists
from execution_reporter import Cancelled

NEEDED = "/usr/libexec/platform-python3.6m"
RPM = "http://linux.duke.edu/metadata/rpm"


class Log(core.Reporter):
    def __init__(self) -> None:
        super().__init__()
        self.lines: list[str] = []

    def log(self, message: str) -> None:
        self.lines.append(message)

    def warn(self, message: str) -> None:
        self.lines.append("WARNING: " + message)


def _package(name: str, requires: tuple[str, ...] = (), version: str = "1") -> str:
    needs = "".join(f'<rpm:entry name="{item}"/>' for item in requires)
    checksum = hashlib.sha256(f"{name}{version}".encode()).hexdigest()
    return (f'<package type="rpm"><name>{name}</name><arch>x86_64</arch><version epoch="0" ver="{version}" rel="1"/>'
            f'<checksum type="sha256" pkgid="YES">{checksum}</checksum><location href="{name}-{version}.rpm"/>'
            f'<format><rpm:requires>{needs}</rpm:requires></format></package>')


def _repository(root: Path, packages: list[str], files: dict[str, list[str]], *, spoil: bool = False) -> core.RepoSpec:
    """Write a repository whose filelists alone name ``files`` ({package id source: paths})."""
    data = root / "repodata"
    data.mkdir(parents=True)
    primary = (f'<metadata xmlns="http://linux.duke.edu/metadata/common" xmlns:rpm="{RPM}">'
               + "".join(packages) + "</metadata>").encode()
    listing = ('<filelists xmlns="http://linux.duke.edu/metadata/filelists" packages="9">' + "".join(
        f'<package pkgid="{hashlib.sha256(owner.encode()).hexdigest()}" name="x" arch="x86_64">'
        f'<version epoch="0" ver="1" rel="1"/>' + "".join(f"<file>{path}</file>" for path in paths) + "</package>"
        for owner, paths in files.items()) + "</filelists>").encode()
    rows = ""
    for kind, body in (("primary", primary), ("filelists", listing)):
        packed = gzip.compress(body)
        digest = hashlib.sha256(packed).hexdigest()
        (data / f"{kind}.xml.gz").write_bytes(b"spoiled" if spoil and kind == "filelists" else packed)
        rows += (f'<data type="{kind}"><checksum type="sha256">{digest}</checksum>'
                 f'<location href="repodata/{kind}.xml.gz"/></data>')
    (data / "repomd.xml").write_text(
        f'<repomd xmlns="http://linux.duke.edu/metadata/repo">{rows}</repomd>', encoding="utf-8")
    return core.RepoSpec(root.name, root.as_uri(), "dependency")


def _resolve(packages: list[core.Package], *roots: str, log: core.Reporter | None = None):
    return core.resolve([(root, None, None) for root in roots], packages, "x86_64",
                        core.BuildOptions(), log or core.Reporter())


def _loaded(*repos: core.RepoSpec, log: core.Reporter | None = None) -> list[core.Package]:
    return [package for repo in repos for package in core.load_repository(repo, {"x86_64"}, log or core.Reporter())]


def test_unlisted_file_is_found_in_another_repository(tmp_path: Path) -> None:
    app = _repository(tmp_path / "app", [_package("platform-python-devel", (NEEDED,))], {})
    base = _repository(tmp_path / "base", [_package("platform-python"), _package("other")],
                       {"other1": ["/usr/libexec/other"], "platform-python1": ["/etc/x", NEEDED]})
    packages = _loaded(app, base)
    result = _resolve(packages, "platform-python-devel")
    assert not result.unresolved
    assert {package.name for package in result.selected} == {"platform-python-devel", "platform-python"}
    # The bundle's own repository must name the file too, or DNF cannot install from it.
    core.emit_rpm_repository(tmp_path, result.selected, core.Reporter())
    assert f"<file>{NEEDED}</file>".encode() in gzip.decompress((tmp_path / "repodata/primary.xml.gz").read_bytes())


def test_file_lists_are_read_only_when_needed_and_only_once(tmp_path: Path) -> None:
    listing = {"owner1": [NEEDED]}
    rows = [_package("owner"), _package("plain"), _package("app", (NEEDED,)), _package("lost", ("/opt/nowhere",))]
    point, stream = _repository(tmp_path / "8.10", rows, listing), _repository(tmp_path / "8", rows, listing)
    log = Log()
    packages = _loaded(point, stream, log=log)

    def reads() -> int:
        return sum("reading its file list" in line for line in log.lines)
    assert not _resolve(packages, "plain", log=log).unresolved and reads() == 0
    assert not _resolve(packages, "app", log=log).unresolved and reads() == 1
    assert [item.name for item in _resolve(packages, "lost", "app", log=log).unresolved] == ["/opt/nowhere"]
    assert reads() == 1


def test_damaged_file_list_is_not_used(tmp_path: Path) -> None:
    repo = _repository(tmp_path / "base", [_package("app", (NEEDED,)), _package("owner")],
                       {"owner1": [NEEDED]}, spoil=True)
    log = Log()
    result = _resolve(_loaded(repo), "app", log=log)
    assert [item.name for item in result.unresolved] == [NEEDED]
    assert any("file list could not be used" in line and "checksum mismatch" in line for line in log.lines)


@pytest.mark.parametrize("chunk", [1, 7, 64, 1 << 20])
def test_owners_are_found_whatever_the_read_size(monkeypatch: pytest.MonkeyPatch, chunk: int) -> None:
    monkeypatch.setattr(rpm_file_lists, "_CHUNK_BYTES", chunk)
    body = (b'<?xml version="1.0"?>\n<filelists xmlns="f" packages="3">\n'
            b'<package pkgid="AA" name="a" arch="x86_64">\n  <file>/a</file>\n  <file type="dir">/shared</file>\n</package>\n'
            b'<package name="b" arch="noarch" pkgid="bb"><file type="ghost">/x&amp;y</file><file>/a/longer</file></package>\n'
            b'<package pkgid="cc" name="c" arch="x86_64"><file>/shared</file><file>/nota</file></package></filelists>')
    owners = rpm_file_lists.file_owners(io.BytesIO(body), {"/a", "/shared", "/x&y", "/absent"}, core.Reporter())
    assert {key: sorted(value) for key, value in owners.items()} == {
        "aa": ["/a", "/shared"], "bb": ["/x&y"], "cc": ["/shared"]}


def test_cancelling_while_reading_a_file_list_stops_the_build(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = _repository(tmp_path / "base", [_package("app", (NEEDED,)), _package("owner")], {"owner1": [NEEDED]})
    packages = _loaded(repo)

    def cancelled(*_args: object) -> dict[str, list[str]]:
        raise Cancelled("Operation cancelled")
    monkeypatch.setattr(rpm_file_lists, "file_owners", cancelled)
    with pytest.raises(Cancelled):
        _resolve(packages, "app")
