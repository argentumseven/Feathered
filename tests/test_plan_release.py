"""One click must publish the version on main after its own tests passed, and nothing else."""
import io
import json
import urllib.error

import pytest

import plan_release
from plan_release import passing_gate_run, plan
from verify_release_gate_run import REQUIRED_JOBS, api

COMMIT = 'a' * 40
GATE = '.github/workflows/windows-release.yml'


def missing(code=404):
    return urllib.error.HTTPError('https://api.github.com', code, 'missing', {}, io.BytesIO())


class GitHub:
    """The parts of the API that planning reads. Each poll of the runs uses the next answer."""

    def __init__(self, *polls, released=(), tags=None, failing=()):
        self.polls, self.released, self.tags, self.failing = list(polls), released, tags or {}, failing

    def __call__(self, path):
        if path.startswith('releases/tags/'):
            if path.rpartition('/')[2] in self.released:
                return {'id': 1}
            raise missing()
        if path.startswith('commits/refs/tags/'):
            if (tag := path.rpartition('/')[2]) in self.tags:
                return {'sha': self.tags[tag]}
            raise missing(422)
        if '/runs?' in path:
            assert f'head_sha={COMMIT}&event=push' in path
            self.runs = self.polls.pop(0) if len(self.polls) > 1 else self.polls[0]
            return {'workflow_runs': [dict(id=number, status=status, html_url=f'https://example.invalid/{number}')
                                      for number, status in self.runs]}
        number = int(path.split('/')[2].partition('?')[0])
        if '/jobs?' in path:
            return {'jobs': [dict(name=name, head_sha=COMMIT, status='completed',
                                  conclusion='failure' if number in self.failing else 'success')
                             for name in REQUIRED_JOBS]}
        return dict(head_sha=COMMIT, path=GATE, event='push', status=dict(self.runs)[number])


class Clock:
    now = 0.0

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


def find(github):
    clock = Clock()
    return passing_gate_run(github, COMMIT, clock=clock, sleep=clock.sleep), clock.now


@pytest.fixture
def source(tmp_path):
    (tmp_path / 'core.py').write_text('FEATHERED_VERSION = "1.6.0"\n')
    (tmp_path / 'RELEASE-1.6.0.md').write_text('notes')
    return tmp_path


def test_main_is_released_as_the_version_it_declares(source):
    assert plan(source, GitHub([(7, 'completed')]), COMMIT, 'refs/heads/main') == {
        'tag': 'v1.6.0', 'commit': COMMIT, 'gate_run_id': '7'}


def test_clicking_right_after_a_merge_waits_for_the_tests():
    github = GitHub([], [(7, 'queued')], [(7, 'in_progress')], [(7, 'completed')])
    assert find(github) == (7, 90)


def test_a_passing_run_counts_when_another_run_of_the_same_commit_failed():
    assert find(GitHub([(9, 'completed'), (7, 'completed')], failing={9})) == (7, 0)


def test_failed_tests_stop_the_release_and_link_to_the_run():
    with pytest.raises(RuntimeError, match=r'did not pass: .*example.invalid/7'):
        find(GitHub([(7, 'completed')], failing={7}))


def test_a_running_retry_is_awaited_although_an_earlier_run_failed():
    github = GitHub([(9, 'in_progress'), (7, 'completed')], [(9, 'completed'), (7, 'completed')], failing={7})
    assert find(github) == (9, 30)


@pytest.mark.parametrize('runs,message', [([], 'No tests ran'), ([(7, 'in_progress')], 'still running')])
def test_waiting_ends(runs, message):
    with pytest.raises(RuntimeError, match=message):
        find(GitHub(runs))


@pytest.mark.parametrize('ref', ['refs/heads/fix/something', 'refs/tags/v1.6.0'])
def test_only_main_is_released(source, ref):
    with pytest.raises(RuntimeError, match='branch set to main'):
        plan(source, GitHub([(7, 'completed')]), COMMIT, ref)


def test_a_published_version_is_never_replaced(source):
    with pytest.raises(RuntimeError, match='1.6.0 is already released'):
        plan(source, GitHub([(7, 'completed')], released={'v1.6.0'}), COMMIT, 'refs/heads/main')


def test_release_notes_are_required(source):
    (source / 'RELEASE-1.6.0.md').unlink()
    with pytest.raises(RuntimeError, match='RELEASE-1.6.0.md are missing'):
        plan(source, GitHub([(7, 'completed')]), COMMIT, 'refs/heads/main')


def test_an_existing_tag_is_used_only_for_the_same_commit(source):
    github = GitHub([(7, 'completed')], tags={'v1.6.0': COMMIT})
    assert plan(source, github, COMMIT, 'refs/heads/main')['tag'] == 'v1.6.0'
    github.tags['v1.6.0'] = 'b' * 40
    with pytest.raises(RuntimeError, match='already marks another commit, bbbbbbbbbbbb'):
        plan(source, github, COMMIT, 'refs/heads/main')


def test_an_unreadable_answer_is_not_taken_for_an_unreleased_version(source):
    def refused(path):
        raise missing(403)
    with pytest.raises(urllib.error.HTTPError):
        plan(source, refused, COMMIT, 'refs/heads/main')


def test_brief_github_outages_are_retried(monkeypatch):
    answers = [urllib.error.URLError('reset'), missing(502), io.BytesIO(json.dumps({'ok': True}).encode())]
    pauses = []

    def urlopen(request, timeout):
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer
    monkeypatch.setattr('urllib.request.urlopen', urlopen)
    monkeypatch.setattr('time.sleep', pauses.append)
    assert api('owner/name', 'token')('releases') == {'ok': True}
    assert pauses == [2, 5]


def test_the_plan_reaches_the_publishing_job(source, monkeypatch, tmp_path):
    output = tmp_path / 'output'
    monkeypatch.setattr(plan_release, '__file__', str(source / 'plan_release.py'))
    monkeypatch.setattr(plan_release, 'api', lambda repo, token: GitHub([(7, 'completed')]))
    monkeypatch.setenv('GITHUB_OUTPUT', str(output))
    monkeypatch.setattr('sys.argv', ['plan_release.py', '--repo', 'owner/name', '--commit', COMMIT,
                                     '--ref', 'refs/heads/main'])
    plan_release.main()
    assert output.read_text() == f'tag=v1.6.0\ncommit={COMMIT}\ngate_run_id=7\n'
