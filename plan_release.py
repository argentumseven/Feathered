"""Work out what one click on "Run workflow" publishes, or say plainly why it cannot.

The version comes from core.py on main and the passing test run is looked up,
so nobody has to push a tag or copy a run number.
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import time
from typing import Any, Callable
import urllib.error

from prepare_release_assets import source_version
from verify_release_gate_run import Get, api, fetch, verify

GATE_WORKFLOW = 'windows-release.yml'
RUN_MUST_APPEAR_SECONDS = 5 * 60
RUN_MUST_FINISH_SECONDS = 45 * 60


def _find(get: Get, path: str) -> Any:
    """Return None for something that does not exist yet."""
    try:
        return get(path)
    except urllib.error.HTTPError as exc:
        # GitHub answers 422, not 404, for a commit lookup by an unknown tag.
        if exc.code in (404, 422):
            return None
        raise


def passing_gate_run(get: Get, commit: str, *, clock: Callable[[], float] = time.monotonic,
                     sleep: Callable[[float], None] = time.sleep) -> int:
    """Find the tests that ran for this commit, waiting while they are still running."""
    started = clock()
    while True:
        runs = get(f'actions/workflows/{GATE_WORKFLOW}/runs'
                   f'?head_sha={commit}&event=push&per_page=100')['workflow_runs']
        problems = []
        for run in runs:
            if run['status'] != 'completed':
                continue
            try:
                verify(*fetch(get, run['id']), commit)
            except RuntimeError as exc:
                problems.append(f'{exc}. See {run["html_url"]}')
            else:
                return int(run['id'])
        if runs and len(problems) == len(runs):
            raise RuntimeError(f'The tests for this commit did not pass: {problems[0]}')
        waited = clock() - started
        if not runs and waited >= RUN_MUST_APPEAR_SECONDS:
            raise RuntimeError('No tests ran for this commit, so it cannot be released.')
        if waited >= RUN_MUST_FINISH_SECONDS:
            raise RuntimeError('The tests for this commit are still running. Try again when they finish.')
        print('Waiting for the tests on main to finish.', flush=True)
        sleep(30)


def plan(root: Path, get: Get, commit: str, ref: str) -> dict[str, str]:
    if ref != 'refs/heads/main':
        raise RuntimeError('Releases are made from main. Run the workflow again with the branch set to main.')
    version = source_version(root)
    tag = f'v{version}'
    if _find(get, f'releases/tags/{tag}') is not None:
        raise RuntimeError(f'Feathered {version} is already released. For a new release, first merge '
                           'a higher FEATHERED_VERSION in core.py and its release notes to main.')
    if not (root / f'RELEASE-{version}.md').is_file():
        raise RuntimeError(f'The release notes RELEASE-{version}.md are missing.')
    tagged = _find(get, f'commits/refs/tags/{tag}')
    if tagged is not None and tagged['sha'] != commit:
        raise RuntimeError(f'The tag {tag} already marks another commit, {tagged["sha"][:12]}. '
                           'Delete that tag, or release a higher version.')
    return {'tag': tag, 'commit': commit, 'gate_run_id': str(passing_gate_run(get, commit))}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', required=True)
    parser.add_argument('--commit', required=True)
    parser.add_argument('--ref', required=True)
    args = parser.parse_args()
    values = plan(Path(__file__).resolve().parent, api(args.repo, os.environ.get('GH_TOKEN', '')),
                  args.commit, args.ref)
    rows = ''.join(f'{name}={value}\n' for name, value in values.items())
    if output := os.environ.get('GITHUB_OUTPUT'):
        with open(output, 'a', encoding='utf-8') as handle:
            handle.write(rows)
    print(rows, end='')


if __name__ == '__main__':
    try:
        main()
    except (RuntimeError, OSError, KeyError, TypeError, ValueError) as exc:
        print(f'::error::{exc}')
        raise SystemExit(1) from exc
