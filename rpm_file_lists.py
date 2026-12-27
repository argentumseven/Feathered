"""Find the owners of files that RPM package lists leave out.

An RPM repository's primary metadata names only common files, such as those in
/usr/bin. A dependency on any other path, such as platform-python-devel's on
/usr/libexec/platform-python3.6m, can only be answered from the filelists
metadata. That is far larger, so it is read only when a build needs it.
"""
from __future__ import annotations

import re
from typing import IO, Dict, List, Sequence, Set
from xml.sax.saxutils import escape

from core_models import Package, ProviderMatch, RepoDataRef, Requirement
from execution_reporter import Cancelled, Reporter
from repository_config import RepoSpec

_FILE = re.compile(rb">([^<]*)</file>")
_PACKAGE_ID = re.compile(rb'<package\s[^>]*?\bpkgid="([^"]+)"')
_CHUNK_BYTES = 8 * 1024 * 1024
_MAX_PACKAGE_BYTES = 128 * 1024 * 1024


def file_owners(stream: IO[bytes], paths: Set[str], reporter: Reporter) -> Dict[str, List[str]]:
    """Return ``{package checksum: [paths]}`` for the packages that own ``paths``."""
    wanted = {escape(path).encode(): path for path in paths}
    owners: Dict[str, List[str]] = {}
    pending = b""
    while True:
        reporter.check_cancel()
        chunk = stream.read(_CHUNK_BYTES)
        if not chunk:
            return owners
        pending += chunk
        end = pending.rfind(b"</package>")
        if end < 0:
            if len(pending) > _MAX_PACKAGE_BYTES:
                raise RuntimeError("file list contains an unreasonably large package record")
            continue
        for encoded in wanted.keys() & set(_FILE.findall(pending, 0, end)):
            entry = b">" + encoded + b"</file>"
            position = pending.find(entry, 0, end)
            while position >= 0:
                package = _PACKAGE_ID.match(pending, max(0, pending.rfind(b"<package", 0, position)))
                if package is not None:
                    owners.setdefault(package.group(1).decode("ascii", "replace").lower(), []).append(
                        wanted[encoded])
                position = pending.find(entry, position + 1, end)
        pending = pending[end:]


def _read_owners(repo: RepoSpec, ref: RepoDataRef, paths: Set[str], reporter: Reporter) -> Dict[str, List[str]]:
    import core
    from module_policy import fetch_verified_metadata
    compressed = fetch_verified_metadata(repo, "filelists", ref, reporter)
    with core.decompress_metadata_stream(
            compressed, ref.url, max_bytes=core.MAX_RPM_METADATA_EXPANDED_BYTES) as stream:
        if ref.open_checksum and core.repository_verification_strategy(repo) != "skip-provenance":
            if core._hash_stream(stream, ref.open_checksum_type).lower() != ref.open_checksum.lower():
                raise RuntimeError(f"{repo.name}: filelists expanded metadata checksum mismatch")
        return file_owners(stream, paths, reporter)


def index_unlisted_files(packages: Sequence[Package], index: Dict[str, List[ProviderMatch]],
                         reporter: Reporter) -> bool:
    """Add the owners of every required but unlisted file to ``packages`` and ``index``.

    All such files are looked up together, and each repository is asked about a
    file once. Returns whether an owner was found.
    """
    missing = {requirement.name for package in packages for requirement in package.requires
               if requirement.name.startswith("/") and requirement.name not in index}
    by_repo: Dict[int, List[Package]] = {}
    for package in packages:
        by_repo.setdefault(id(package.repo), []).append(package)
    found = False
    results: Dict[object, Dict[str, List[str]]] = {}
    for members in by_repo.values():
        repo = members[0].repo
        ref = getattr(repo, "file_list_ref", None)
        searched: Set[str] = getattr(repo, "searched_files", set())
        paths = missing - searched
        if ref is None or not paths:
            continue
        # A point release and the current stream often publish the same list.
        key = (ref.checksum or ref.url, frozenset(paths))
        if key not in results:
            reporter.log(f"{repo.name}: reading its file list for {len(paths)} file(s) that the "
                         "package lists do not mention")
            try:
                results[key] = _read_owners(repo, ref, paths, reporter)
            except Cancelled:
                raise
            except (RuntimeError, OSError) as exc:
                reporter.warn(f"{repo.name}: the file list could not be used, so a dependency on "
                              f"one of its files may stay unresolved: {exc}")
                results[key] = {}
        setattr(repo, "searched_files", searched | paths)
        for package in members:
            checksums = {package.checksum.lower(), *(value.lower() for value in package.digests.values())}
            for path in {path for checksum in checksums for path in results[key].get(checksum, ())}:
                package.files.append(path)
                index.setdefault(path, []).append(ProviderMatch(package, Requirement(path, kind="provides")))
                found = True
    return found


__all__ = ["file_owners", "index_unlisted_files"]
