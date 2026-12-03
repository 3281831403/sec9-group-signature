"""Public contract tests for group membership signatures."""

from __future__ import annotations

import pytest

from groupsig import (
    add_member,
    create_group,
    decode_signature,
    encode_signature,
    revoke,
    rotate_epoch,
    seal_group,
    sign,
    verify,
)

SEED = bytes(range(32))
SEED2 = bytes(range(1, 33))
SEED3 = bytes(range(2, 34))
SEED4 = bytes(range(3, 35))
MESSAGE = b"hello group"


def _open_group() -> dict:
    group = create_group(SEED)
    group = add_member(group, b"alice", SEED2)
    return add_member(group, b"bob", SEED3)


def _sealed_group() -> dict:
    return seal_group(_open_group())


def test_public_group_creation() -> None:
    group = create_group(SEED)
    assert group["phase"] == "created"
    assert group["epoch"] == 1
    assert group["secret"] == 347054663
    assert group["public"] == 935374441
    assert create_group(SEED) == group
    assert create_group(SEED2)["public"] != group["public"]
    with pytest.raises(ValueError):
        create_group(SEED + b"\x00")
    with pytest.raises(ValueError):
        create_group(SEED[:16])


def test_public_membership_admission() -> None:
    group = create_group(SEED)
    group = add_member(group, b"alice", SEED2)
    assert group["phase"] == "open"
    assert group["members"][0]["public"] == 286610547
    group = add_member(group, b"bob", SEED3)
    assert group["members"][1]["public"] == 213103836
    with pytest.raises(ValueError):
        add_member(group, b"alice", SEED3)
    with pytest.raises(ValueError):
        add_member(group, b"x" * 33, SEED2)
    sealed = seal_group(group)
    assert sealed["phase"] == "sealed"
    with pytest.raises(ValueError):
        seal_group(sealed)
    with pytest.raises(ValueError):
        add_member(sealed, b"dave", SEED4)


def test_public_signing_window() -> None:
    with pytest.raises(ValueError):
        seal_group(create_group(SEED))
    with pytest.raises(ValueError):
        sign(_open_group(), b"alice", SEED2, MESSAGE)
    group = _sealed_group()
    signature = sign(group, b"alice", SEED2, MESSAGE)
    assert signature["public"] == 286610547
    assert signature["commitment"] == 613472796
    assert signature["response"] == 325359107
    assert signature["epoch"] == 1
    with pytest.raises(ValueError):
        sign(group, b"mallory", SEED4, MESSAGE)
    with pytest.raises(ValueError):
        sign(group, b"alice", SEED3, MESSAGE)
    with pytest.raises(ValueError):
        sign(revoke(group, b"alice"), b"alice", SEED2, MESSAGE)


def test_public_verification_policy() -> None:
    group = _sealed_group()
    signature = sign(group, b"alice", SEED2, MESSAGE)
    assert verify(group, MESSAGE, signature) is True
    assert verify(group, b"other", signature) is False
    assert verify(group, MESSAGE, dict(signature, response=signature["response"] + 1)) is False
    assert verify(revoke(group, b"alice"), MESSAGE, signature) is False
    assert verify(rotate_epoch(group), MESSAGE, signature) is False


def test_public_canonical_record() -> None:
    group = _sealed_group()
    signature = sign(group, b"alice", SEED2, MESSAGE)
    text = encode_signature(signature)
    assert text == "gsig1 11155473 2490da1c 13649603 01"
    assert decode_signature(text) == signature
    assert decode_signature(encode_signature(signature)) == signature
    for bad in (
        "GSIG1 11155473 2490da1c 13649603 01",
        "gsig1 11155473 2490da1c 13649603 01 ",
        "gsig1 1115547 2490da1c 13649603 01",
        "gsig1 11155473 2490da1c 13649603 1",
        "gsig1 11155473 2490da1c 13649603 00",
        "gsig1 11155473 2490da1c 13649603",
    ):
        with pytest.raises(ValueError):
            decode_signature(bad)
    with pytest.raises(ValueError):
        encode_signature(dict(signature, public=0))