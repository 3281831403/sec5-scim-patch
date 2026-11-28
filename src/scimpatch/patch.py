"""SCIM 2.0 PATCH operation parsing, validation and application."""

from __future__ import annotations

import copy
import json
import re
from collections.abc import Mapping, Sequence

_OPS = ("add", "replace", "remove")
_FILTER_RE = re.compile(
    r'^(?P<name>[^\[\]]+)\[(?P<attr>[A-Za-z0-9_.]+)\s+eq\s+"(?P<value>[^"]*)"\]$'
)


def parse_patch(body):
    """Parse a PATCH request body into normalized operations."""
    if isinstance(body, (bytes, bytearray)):
        try:
            body = bytes(body).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("body is not UTF-8") from exc
    if isinstance(body, str):
        try:
            data = json.loads(body)
        except json.JSONDecodeError as exc:
            raise ValueError("body is not JSON") from exc
    else:
        data = body

    if not isinstance(data, Mapping):
        raise ValueError("patch body must be an object")
    if "Operations" not in data:
        raise ValueError("Operations is required")
    raw_ops = data["Operations"]
    if not isinstance(raw_ops, Sequence) or isinstance(raw_ops, (str, bytes)):
        raise ValueError("Operations must be a list")

    operations = []
    for raw in raw_ops:
        if not isinstance(raw, Mapping):
            raise ValueError("each operation must be an object")
        name = raw.get("op")
        if not isinstance(name, str):
            raise ValueError("operation is missing a recognizable op")
        normalized = name.strip().lower()
        if normalized not in _OPS:
            raise ValueError("unknown op: " + name)
        operation = dict(raw)
        operation["op"] = normalized
        path = operation.get("path")
        if path is not None and not isinstance(path, str):
            raise ValueError("path must be a string")
        operations.append(operation)
    return operations


def _split_segments(path):
    """Split a path on dots that are outside filters and quotes."""
    parts = []
    buf = []
    depth = 0
    in_quote = False
    for char in path:
        if char == '"' and depth > 0:
            in_quote = not in_quote
            buf.append(char)
        elif char == "[" and not in_quote:
            depth += 1
            buf.append(char)
        elif char == "]" and not in_quote:
            depth -= 1
            buf.append(char)
        elif char == "." and depth == 0 and not in_quote:
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(char)
    parts.append("".join(buf))
    return parts


def _parse_path(path):
    """Split a patch path into (attribute, filter) segments."""
    if not isinstance(path, str) or not path.strip():
        raise ValueError("path must be a non-empty string")
    segments = []
    for chunk in _split_segments(path):
        if not chunk.strip():
            raise ValueError("path contains an empty segment")
        if "[" in chunk or "]" in chunk:
            match = _FILTER_RE.match(chunk)
            if not match:
                raise ValueError("invalid filter segment: " + chunk)
            name = match.group("name").strip()
            if not name:
                raise ValueError("path contains an empty segment")
            segments.append((name, (match.group("attr"), match.group("value"))))
        else:
            name = chunk.strip()
            if not name:
                raise ValueError("path contains an empty segment")
            segments.append((name, None))
    return segments


def _resolve_key(names, schema):
    """Resolve attribute names to a schema key using its case rules."""
    candidates = [key for key in schema if key.count(".") == len(names) - 1]
    for index, name in enumerate(names):
        leaf = index == len(names) - 1
        matched = []
        for key in candidates:
            part = key.split(".")[index]
            if leaf and schema[key].get("caseExact"):
                ok = part == name
            else:
                ok = part.lower() == name.lower()
            if ok:
                matched.append(key)
        candidates = matched
        if not candidates:
            raise ValueError("unknown attribute: " + ".".join(names))
    if len(candidates) > 1:
        exact = [key for key in candidates if key.split(".")[-1] == names[-1]]
        if exact:
            candidates = exact
    return candidates[0]


def _target_spec(segments, schema):
    """Return the resolved segments and schema entry of a patch target."""
    names = [name for name, _filter in segments]
    key = _resolve_key(names, schema)
    canonical = key.split(".")
    resolved = [
        (canonical[index], segments[index][1]) for index in range(len(segments))
    ]
    return resolved, schema[key]


def _check_op(op, schema):
    """Return a problem code for one operation, or None when acceptable."""
    if not isinstance(op, Mapping):
        return "unknown-op"
    name = op.get("op")
    mode = name.strip().lower() if isinstance(name, str) else ""
    if mode not in _OPS:
        return "unknown-op"
    path = op.get("path")
    if path is None or (isinstance(path, str) and not path.strip()):
        return "missing-path"
    if not isinstance(path, str):
        return "bad-path"
    try:
        segments = _parse_path(path)
    except ValueError:
        return "bad-path"
    try:
        _, spec = _target_spec(segments, schema)
    except ValueError:
        return "unknown-path"
    if spec.get("immutable") or spec.get("readOnly"):
        return "immutable-path"
    if mode in ("add", "replace") and "value" not in op:
        return "missing-value"
    return None


def validate_patch(ops, schema):
    """Return the problem codes found in a list of operations."""
    if not isinstance(ops, Sequence) or isinstance(ops, (str, bytes)):
        return ["bad-ops"]
    if not isinstance(schema, Mapping):
        return ["bad-schema"]
    problems = []
    for op in ops:
        code = _check_op(op, schema)
        if code:
            problems.append(code)
    return problems


def _match_index(items, filter_spec):
    """Return the position of the first element matching a filter."""
    attr, wanted = filter_spec
    for position, element in enumerate(items):
        if not isinstance(element, Mapping):
            continue
        for key, current in element.items():
            if (
                isinstance(key, str)
                and key.lower() == attr.lower()
                and current == wanted
            ):
                return position
    raise ValueError("filter matched nothing: " + attr)


def _resolve_container(resource, segments, create=False):
    """Walk the intermediate segments and return the parent of the leaf."""
    container = resource
    for name, filter_spec in segments[:-1]:
        if filter_spec is not None:
            items = container.get(name)
            if not isinstance(items, list):
                raise ValueError("filter on a non-list attribute: " + name)
            position = _match_index(items, filter_spec)
            container = items[position]
        else:
            if name not in container:
                if not create:
                    raise ValueError("path does not exist: " + name)
                container[name] = {}
            container = container[name]
        if not isinstance(container, dict):
            raise ValueError("path traverses a non-object value")
    return container, segments[-1]


def _remove(resource, segments):
    """Remove the target of a patch path."""
    container, (name, filter_spec) = _resolve_container(resource, segments)
    if filter_spec is not None:
        items = container.get(name)
        if not isinstance(items, list):
            raise ValueError("filter on a non-list attribute: " + name)
        position = _match_index(items, filter_spec)
        del items[position]
        return
    if name not in container:
        raise ValueError("path does not exist: " + name)
    del container[name]


def _assign(container, name, filter_spec, spec, value, mode):
    """Assign a value to the leaf of a patch path."""
    if filter_spec is not None:
        items = container.get(name)
        if not isinstance(items, list):
            raise ValueError("filter on a non-list attribute: " + name)
        position = _match_index(items, filter_spec)
        element = items[position]
        if (
            mode == "add"
            and isinstance(element, Mapping)
            and isinstance(value, Mapping)
        ):
            merged = copy.deepcopy(dict(element))
            merged.update(copy.deepcopy(dict(value)))
            items[position] = merged
        else:
            items[position] = copy.deepcopy(value)
        return

    if spec.get("multiValued"):
        incoming = copy.deepcopy(value if isinstance(value, list) else [value])
        if mode == "add":
            existing = container.get(name)
            if isinstance(existing, list):
                existing.extend(incoming)
            else:
                container[name] = incoming
        else:
            container[name] = incoming
        return

    if (
        mode == "add"
        and isinstance(container.get(name), Mapping)
        and isinstance(value, Mapping)
    ):
        merged = copy.deepcopy(dict(container[name]))
        merged.update(copy.deepcopy(dict(value)))
        container[name] = merged
        return
    container[name] = copy.deepcopy(value)


def _apply_one(resource, op, schema):
    """Apply one operation to a mutable resource copy."""
    code = _check_op(op, schema)
    if code:
        raise ValueError(code)

    mode = op["op"].strip().lower()
    segments, spec = _target_spec(_parse_path(op["path"]), schema)

    if mode == "remove":
        _remove(resource, segments)
        return

    value = op.get("value")
    if mode == "replace" and value is None:
        _remove(resource, segments)
        return

    container, (name, filter_spec) = _resolve_container(
        resource, segments, create=(mode == "add")
    )
    _assign(container, name, filter_spec, spec, value, mode)


def apply_patch(resource, ops, schema):
    """Apply a patch atomically and return the updated resource."""
    if not isinstance(resource, Mapping):
        raise ValueError("resource must be a mapping")
    if not isinstance(schema, Mapping):
        raise ValueError("schema must be a mapping")
    if isinstance(ops, Mapping):
        ops = parse_patch(ops)
    if not isinstance(ops, Sequence) or isinstance(ops, (str, bytes)):
        raise ValueError("ops must be a sequence")

    result = copy.deepcopy(dict(resource))
    for op in ops:
        _apply_one(result, op, schema)
    return result


def _walk_diff(before, after, prefix, changed):
    """Collect the dotted paths that differ between two values."""
    if isinstance(before, Mapping) and isinstance(after, Mapping):
        for key in set(before) | set(after):
            path = key if not prefix else prefix + "." + key
            if key not in before or key not in after:
                changed.add(path)
            else:
                _walk_diff(before[key], after[key], path, changed)
        return
    if before != after and prefix:
        changed.add(prefix)


def diff_paths(before, after):
    """Return the sorted dotted paths that differ between two resources."""
    if not isinstance(before, Mapping) or not isinstance(after, Mapping):
        raise ValueError("diff operands must be mappings")
    changed = set()
    _walk_diff(dict(before), dict(after), "", changed)
    return sorted(changed)


def apply_batch(items):
    """Apply independent patch requests and report one result per id."""
    if not isinstance(items, Sequence) or isinstance(items, (str, bytes)):
        raise ValueError("items must be a sequence")

    results = {}
    for item in items:
        if not isinstance(item, Mapping):
            raise ValueError("each item must be a mapping")
        item_id = item.get("id")
        if not isinstance(item_id, str) or not item_id:
            raise ValueError("each item needs an id")
        try:
            updated = apply_patch(
                item.get("resource", {}),
                item.get("ops", []),
                item.get("schema", {}),
            )
        except ValueError as exc:
            results[item_id] = {"ok": False, "reason": str(exc), "resource": None}
            continue
        results[item_id] = {"ok": True, "reason": None, "resource": updated}
    return results
