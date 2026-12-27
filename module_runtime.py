"""Resolve unambiguous module runtime requirements before RPM selection.

This is a bounded metadata solver. DNF still evaluates the receiver transaction.
When metadata permits different streams, require target state instead of choosing
one by repository order. Contexts are separate builds of one stream. Like DNF, keep
every context whose requirements fit the chosen streams active; the resolver then
prefers the newest package among them.
"""
from __future__ import annotations

import json


def _accepts(stream, constraints):
    values = [str(value) for value in constraints]
    included = {value for value in values if not value.startswith('-')}
    excluded = {value[1:] for value in values if value.startswith('-')}
    return (not included or stream in included) and stream not in excluded


def active_module_documents(documents, inventory, architecture, skipped=None):
    """Return the modulemd documents of every active context.

    With ``skipped``, default streams that cannot be used are recorded there as
    ``{module: reason}`` and left out; otherwise they raise.
    """
    metadata = getattr(inventory, 'metadata', {}) if inventory else {}
    states = json.loads(metadata.get('module_states', '{}'))
    defaults = {}
    streams = []
    for document in documents:
        data = document.get('data', {})
        if document.get('document') == 'modulemd-defaults' and data.get('stream') is not None:
            name, stream = str(data['module']), str(data['stream'])
            if name in defaults and defaults[name] != stream:
                raise RuntimeError(f'{name}: conflicting module defaults across repositories')
            defaults[name] = stream
        elif document.get('document') == 'modulemd' and data.get('arch', architecture) == architecture:
            streams.append(data)

    # Old module builds remain usable RPM candidates within the chosen context.
    # Runtime constraints and demodularization come from its newest module build.
    groups = {}
    for data in streams:
        key = (str(data['name']), str(data['stream']), str(data.get('context', '')))
        groups.setdefault(key, []).append(data)
    variants = {}
    alternatives = {}
    platform_streams = set()
    for (name, stream, context), rows in groups.items():
        latest = max(int(row.get('version', 0)) for row in rows)
        for row in rows:
            if int(row.get('version', 0)) != latest:
                continue
            for block in row.get('dependencies', []) or [{}]:
                requires = {str(key): sorted(str(value) for value in values)
                            for key, values in block.get('requires', {}).items()}
                alternatives.setdefault((name, stream, context), []).append(requires)
                if (stream, requires) not in variants.setdefault(name, []):
                    variants[name].append((stream, requires))
                platform_streams.update(value for value in requires.get('platform', [])
                                        if not value.startswith('-'))

    platform = metadata.get('platform_id', '')
    if platform:
        if not platform.startswith('platform:') or not platform.split(':', 1)[1]:
            raise RuntimeError('Invalid captured module platform_id; collect the target inventory again')
        platform_streams = {platform.split(':', 1)[1]}
    # Metadata that accepts any platform does not name one.
    variants['platform'] = [(stream, {}) for stream in sorted(platform_streams) or ['']]
    disabled = {name for name, state in states.items() if state.get('state') == 'disabled'}
    enabled = {name: str(state.get('stream', '')) for name, state in states.items()
               if state.get('state') == 'enabled'}
    active = {name: stream for name, stream in defaults.items() if name in variants}
    active.update({name: stream for name, stream in enabled.items() if name in variants})
    active = {name: stream for name, stream in active.items() if name not in disabled}
    if not active:
        return []

    def solve(streams, unique=True):
        # Each stack item is one consistent partial assignment of streams to modules.
        # Requirements are checked again when a cycle reaches an already assigned module.
        stack = [({}, {name: [[stream]] for name, stream in streams.items()})]
        solution = None
        visited = set()
        while stack:
            chosen, constraints = stack.pop()
            state = (frozenset(chosen.items()),
                     frozenset((name, frozenset(tuple(rule) for rule in rules if rule))
                               for name, rules in constraints.items()))
            if state in visited:
                continue
            visited.add(state)
            if len(visited) > 10000:
                raise RuntimeError('Module dependency search exceeded its limit; capture explicit target streams or narrow the repositories')
            if any(name in disabled or any(not _accepts(chosen[name], rule) for rule in rules)
                   for name, rules in constraints.items() if name in chosen):
                continue
            pending = [name for name in constraints if name not in chosen]
            if not pending:
                if not unique:
                    return chosen
                if solution is not None and chosen != solution:
                    differing = sorted(name for name in set(solution) | set(chosen)
                                       if solution.get(name) != chosen.get(name))
                    raise RuntimeError('Ambiguous module streams: ' + ', '.join(differing)
                                       + '. Capture the target module state or narrow the source repositories.')
                solution = chosen
                continue
            choices = {}
            for name in pending:
                choices[name] = [variant for variant in variants.get(name, [])
                                 if name not in disabled
                                 and (name not in enabled or variant[0] == enabled[name])
                                 and all(_accepts(variant[0], rule) for rule in constraints[name])]
            name = min(pending, key=lambda item: (len(choices[item]), item))
            for variant in choices[name]:
                updated = {key: list(value) for key, value in constraints.items()}
                for dependency, values in variant[1].items():
                    updated.setdefault(dependency, []).append(values)
                stack.append((dict(chosen, **{name: variant[0]}), updated))
        return solution

    def incompatible(streams):
        requested = ', '.join(f'{name}:{stream}' for name, stream in sorted(streams.items()))
        return ('No compatible module runtime dependency set for ' + requested
                + '. Check disabled streams, dependency metadata, and the captured platform_id.')

    solution = solve(active)
    if solution is None and skipped is not None:
        # A default is only a preference. DNF leaves out one that the target's
        # enabled or disabled streams rule out, and keeps the rest.
        required = {name: stream for name, stream in active.items() if name in enabled}
        for name in sorted(set(active) - set(required)):
            alone = {name: active[name]}
            if solve({**required, **alone}, unique=False) is None:
                skipped[name] = incompatible(alone)
                del active[name]
        solution = solve(active) if active else {}
    if solution is None:
        raise RuntimeError(incompatible(active))

    def fits(requires):
        return all(name in solution and _accepts(solution[name], values)
                   for name, values in requires.items())
    return [row for key, rows in groups.items()
            if solution.get(key[0]) == key[1] and any(fits(requires) for requires in alternatives[key])
            for row in rows]


def module_components(documents):
    """Group modules linked by runtime requirements; platform is checked separately."""
    graph = {}
    named = []
    for document in documents:
        data = document.get('data', {})
        name = data.get('name') if document.get('document') == 'modulemd' else data.get('module')
        if name is None:
            continue
        name = str(name)
        graph.setdefault(name, set())
        named.append((name, document))
        if document.get('document') != 'modulemd':
            continue
        for block in data.get('dependencies', []):
            for dependency in block.get('requires', {}):
                dependency = str(dependency)
                if dependency == 'platform':
                    continue
                graph[name].add(dependency)
                graph.setdefault(dependency, set()).add(name)
    remaining = set(graph)
    while remaining:
        pending = [min(remaining)]
        component = set()
        while pending:
            name = pending.pop()
            if name in component:
                continue
            component.add(name)
            pending.extend(graph[name] - component)
        remaining.difference_update(component)
        yield [document for name, document in named if name in component]
