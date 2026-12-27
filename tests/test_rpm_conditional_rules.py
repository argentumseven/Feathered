"""RPM `(A if B)` rules must block a bundle only when B can be on the target."""
import pytest

import core
from rpm_resolution import split_rich_and
from test_feather import rpm_pkg
from transaction_inventory import rpm_retained_failures

NESTED = '((tool >= 2 with (tool < 5 or tool >= 7)) if tool)'


def resolve(packages, roots=('app',), **options):
    log = []
    result = core.resolve([(name, None, None) for name in roots], packages, 'x86_64',
                          core.BuildOptions(**options), core.Reporter(log=log.append))
    # Each resolution pass repeats its log lines.
    return result, sorted({line for line in log if line.startswith('SKIP')})


def names(result):
    return {package.name for package in result.selected}


def missing(result):
    return [requirement.name for requirement in result.unresolved]


def app(*rules):
    return rpm_pkg('app', '1', [core.Requirement(rule) for rule in rules])


@pytest.mark.parametrize('rule', [
    '(sdubby > 1.0-3 if sdubby)',
    '(helper if (sdubby or other))',
    '(helper if sdubby < 2)',
    '(helper if /usr/bin/sdubby)',
    NESTED,
])
def test_rule_about_a_package_no_source_has_does_not_block(rule):
    result, skipped = resolve([app(rule)])
    assert not result.unresolved and names(result) == {'app'}
    assert len(skipped) == 1 and 'no enabled source has' in skipped[0]


def test_dependency_is_still_included_when_available():
    # The target may have a package from elsewhere, so what can be bundled is.
    result, skipped = resolve([app('(helper if elsewhere)'), rpm_pkg('helper', '1')])
    assert names(result) == {'app', 'helper'} and not skipped


@pytest.mark.parametrize('rule, version, expected', [
    ('(helper if trigger)', '1', 'helper'),
    ('(helper if (absent or trigger))', '1', 'helper'),
    ('(helper if trigger < 2)', '1', 'helper'),
    (NESTED.replace('if tool', 'if trigger'), '1', NESTED.replace('if tool', 'if trigger')),
])
def test_rule_about_an_offered_package_still_blocks(rule, version, expected):
    result, _ = resolve([app(rule), rpm_pkg('trigger', version)])
    assert missing(result) == [expected]


def test_offered_version_outside_the_condition_does_not_block():
    result, _ = resolve([app('(helper if trigger < 2)'), rpm_pkg('trigger', '2')])
    assert not result.unresolved


def test_rule_blocks_when_the_bundle_or_the_captured_target_has_the_package():
    trigger = rpm_pkg('trigger', '1')
    result, _ = resolve([app('(helper if trigger)'), trigger], roots=('app', 'trigger'))
    assert missing(result) == ['helper']
    installed = core.Requirement('trigger', 'EQ', '0', '1', '1', 'provides')
    inventory = core.TargetInventory(nevras={trigger.nevra})
    inventory.capabilities['trigger'].append(installed)
    inventory.package_capabilities[trigger.nevra].append(installed)
    result, _ = resolve([app('(helper if trigger)')], target_inventory=inventory)
    assert missing(result) == ['helper']


@pytest.mark.parametrize('version, blocked', [('1', True), ('3', False)])
def test_parenthesized_dependency_of_a_rule_keeps_its_name_and_version(version, blocked):
    """kernel-core writes `((linux-firmware >= 2015) if linux-firmware)`."""
    result, _ = resolve([app('((firmware >= 2) if firmware)'), rpm_pkg('firmware', version)])
    assert missing(result) == (['firmware'] if blocked else [])
    assert ('firmware' in names(result)) is not blocked


def test_captured_target_reads_a_parenthesized_dependency():
    owner, firmware = app('((firmware >= 2) if firmware)'), rpm_pkg('firmware', '3')
    inventory = core.TargetInventory(nevras={owner.nevra, firmware.nevra},
                                     relationships_complete=True, retained_packages=[owner, firmware])
    assert not rpm_retained_failures([], inventory)


BIND = '((python-utils and selinux-utils >= 2) if (targeted or mls))'


@pytest.mark.parametrize('rule, parts', [
    (BIND, ['(python-utils if (targeted or mls))', '(selinux-utils >= 2 if (targeted or mls))']),
    ('(a and b and c >= 2)', ['(a)', '(b)', '(c >= 2)']),
    ('(a and (b or c) and (d with e))', ['(a)', '(b or c)', '(d with e)']),
    ('((a and (b and c)) if d)', ['(a if d)', '(b if d)', '(c if d)']),
    ('(a if (b and c))', ['(a if (b and c))']),
    ('(a or (b and c))', ['(a or (b and c))']),
    ('python3dist(a and b)', ['python3dist(a and b)']),
    (NESTED, [NESTED]),
])
def test_and_rules_are_split_only_where_that_means_the_same(rule, parts):
    assert [part.name for part in split_rich_and(core.Requirement(rule))] == parts


def test_and_rule_includes_every_operand():
    """The DNS server `bind` on Enterprise Linux 8 and 9 has two such rules."""
    utils = [rpm_pkg('python-utils', '1'), rpm_pkg('selinux-utils', '1'), rpm_pkg('selinux-utils', '3')]
    result, _ = resolve([app(BIND), *utils, rpm_pkg('targeted', '1')])
    assert not result.unresolved
    assert {(p.name, p.version) for p in result.selected} == {
        ('app', '1'), ('python-utils', '1'), ('selinux-utils', '3')}
    result, _ = resolve([app('(first and second)'), rpm_pkg('first', '1'), rpm_pkg('second', '1')])
    assert not result.unresolved and names(result) == {'app', 'first', 'second'}


def test_and_rule_names_only_the_missing_operand():
    result, _ = resolve([app(BIND), rpm_pkg('python-utils', '1'), rpm_pkg('targeted', '1')])
    assert missing(result) == ['selinux-utils']


@pytest.mark.parametrize('present, broken', [
    ([], False), (['targeted'], True), (['targeted', 'python-utils'], True),
    (['targeted', 'python-utils', 'selinux-utils'], False),
])
def test_captured_target_checks_every_operand(present, broken):
    retained = [app(BIND), *[rpm_pkg(name, '2') for name in present]]
    inventory = core.TargetInventory(nevras={p.nevra for p in retained},
                                     relationships_complete=True, retained_packages=retained)
    assert bool(rpm_retained_failures([], inventory)) is broken
