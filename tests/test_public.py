"""Public smoke tests for SCIM PATCH handling."""

from __future__ import annotations

import pytest

from scimpatch import apply_batch, apply_patch, parse_patch

SCHEMA = {
    "userName": {"type": "string", "caseExact": True, "immutable": True},
    "displayName": {"type": "string"},
    "nickName": {"type": "string"},
    "externalId": {"type": "string"},
    "name.givenName": {"type": "string"},
    "name.familyName": {"type": "string"},
    "name.nickName": {"type": "string"},
    "emails": {"type": "complex", "multiValued": True},
    "emails.value": {"type": "string"},
    "emails.type": {"type": "string"},
}


def test_parse_patch_normalises_and_rejects_unknown_operations():
    body = {
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
        "Operations": [
            {"op": "Replace", "path": "displayName", "value": "New Name"},
            {"op": "remove", "path": "nickName"},
        ],
    }

    operations = parse_patch(body)

    assert [operation["op"] for operation in operations] == ["replace", "remove"]
    assert operations[0]["path"] == "displayName"
    assert operations[0]["value"] == "New Name"

    with pytest.raises(ValueError):
        parse_patch({"Operations": [{"op": "toggle", "path": "nickName", "value": "x"}]})


def test_attribute_names_follow_schema_case_rules():
    resource = {"displayName": "Old Name", "userName": "alice"}

    updated = apply_patch(
        resource,
        [{"op": "replace", "path": "DISPLAYNAME", "value": "New Name"}],
        SCHEMA,
    )

    assert updated == {"displayName": "New Name", "userName": "alice"}
    assert resource == {"displayName": "Old Name", "userName": "alice"}


def test_remove_requires_a_path():
    with pytest.raises(ValueError):
        apply_patch({"nickName": "ada"}, [{"op": "remove"}], SCHEMA)


def test_add_keeps_sibling_attributes_of_the_parent():
    resource = {"name": {"givenName": "Ada", "familyName": "Lovelace"}}

    updated = apply_patch(
        resource,
        [{"op": "add", "path": "name.nickName", "value": "ada"}],
        SCHEMA,
    )

    assert updated == {
        "name": {
            "givenName": "Ada",
            "familyName": "Lovelace",
            "nickName": "ada",
        }
    }


def test_batch_items_start_from_their_own_resource():
    items = [
        {
            "id": "alpha",
            "resource": {"displayName": "Alpha", "userName": "alice"},
            "ops": [{"op": "replace", "path": "displayName", "value": "Alpha Two"}],
            "schema": SCHEMA,
        },
        {
            "id": "beta",
            "resource": {"displayName": "Beta", "userName": "bob"},
            "ops": [{"op": "replace", "path": "nickName", "value": "b-two"}],
            "schema": SCHEMA,
        },
    ]

    results = apply_batch(items)

    assert results["alpha"] == {
        "ok": True,
        "reason": None,
        "resource": {"displayName": "Alpha Two", "userName": "alice"},
    }
    assert results["beta"] == {
        "ok": True,
        "reason": None,
        "resource": {
            "displayName": "Beta",
            "userName": "bob",
            "nickName": "b-two",
        },
    }