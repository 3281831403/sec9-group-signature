"""Group membership signatures over a prime order subgroup.

The group goes through created, open and sealed before any signature exists.
Signing is a Schnorr style proof with a per member scalar, verification checks
the group policy first (generation, registration, revocation) and the algebraic
equation second, and the canonical text is a fixed width record.
"""

from __future__ import annotations

import hashlib
import re

_P = 1000000007
_Q = 500000003
_G = 4
_MAX_MESSAGE = 256
_MAX_LABEL = 32
_MAX_EPOCH = 255
_SIGNATURE_TEXT = re.compile(
    r"^gsig1 ([0-9a-f]{8}) ([0-9a-f]{8}) ([0-9a-f]{8}) ([0-9a-f]{2})\Z"
)


def _check_seed(seed):
    if not isinstance(seed, (bytes, bytearray)) or len(seed) < 32:
        raise ValueError("invalid seed")
    return bytes(seed)


def _check_label(label):
    if not isinstance(label, (bytes, bytearray)):
        raise ValueError("invalid label")
    label = bytes(label)
    if not (1 <= len(label) <= _MAX_LABEL):
        raise ValueError("invalid label")
    if any(byte < 0x20 or byte > 0x7E for byte in label):
        raise ValueError("invalid label")
    return label


def _check_message(message):
    if not isinstance(message, (bytes, bytearray)):
        raise ValueError("invalid message")
    message = bytes(message)
    if not (1 <= len(message) <= _MAX_MESSAGE):
        raise ValueError("invalid message")
    return message


def _member_scalar(label, seed):
    label = _check_label(label)
    seed = _check_seed(seed)
    raw = hashlib.sha256(
        b"gsig-member|" + len(label).to_bytes(1, "big") + label + seed
    ).digest()
    return int.from_bytes(raw, "big") % (_Q - 1) + 1


def _challenge(commitment, message, epoch, anchor):
    raw = hashlib.sha256(
        b"gsig-chal|"
        + commitment.to_bytes(4, "big")
        + epoch.to_bytes(2, "big")
        + anchor.to_bytes(4, "big")
    ).digest()
    return int.from_bytes(raw, "big") % _Q


def create_group(seed):
    """Stage one: derive the manager key and open an empty group."""
    seed = _check_seed(seed)
    secret = int.from_bytes(hashlib.sha256(b"gsig-group|" + seed).digest(), "big") % (
        _Q - 1
    ) + 1
    return {
        "phase": "created",
        "epoch": 0,
        "secret": secret,
        "public": pow(_G, secret, _P),
        "members": [],
        "revoked": [],
    }


def add_member(group, label, seed):
    """Stage two: register one member and move the group to the open phase."""
    if not isinstance(group, dict) or group.get("phase") not in ("created", "open", "sealed"):
        raise ValueError("bad phase")
    label = _check_label(label)
    seed = _check_seed(seed)
    public = pow(_G, _member_scalar(label, seed), _P)
    if any(member["public"] == public for member in group["members"]):
        raise ValueError("duplicate member")
    opened = dict(group)
    opened["members"] = group["members"] + [{"label": label, "public": public}]
    opened["phase"] = "open"
    return opened


def seal_group(group):
    """Stage three: close admission and allow signing."""
    if not isinstance(group, dict) or group.get("phase") != "open":
        raise ValueError("bad phase")
    if not group["members"]:
        raise ValueError("empty group")
    sealed = dict(group)
    sealed["phase"] = "sealed"
    return sealed


def sign(group, label, seed, message):
    """Stage four: produce one member signature bound to the epoch."""
    if not isinstance(group, dict) or group.get("phase") not in ("open", "sealed"):
        raise ValueError("bad phase")
    label = _check_label(label)
    seed = _check_seed(seed)
    message = _check_message(message)
    scalar = _member_scalar(label, seed)
    public = pow(_G, scalar, _P)
    registered = [member["public"] for member in group["members"]]
    if public not in registered:
        raise ValueError("unknown member")
    if public in group["revoked"]:
        raise ValueError("revoked member")
    epoch = group["epoch"]
    nonce = int.from_bytes(
        hashlib.sha256(
            b"gsig-nonce|" + seed + message
        ).digest(),
        "big",
    ) % (_Q - 1) + 1
    commitment = pow(_G, nonce, _P)
    challenge = _challenge(commitment, message, epoch, group["public"])
    response = (nonce + challenge * scalar) % _Q
    return {
        "public": public,
        "commitment": commitment,
        "response": response,
        "epoch": epoch,
    }


def verify(group, message, signature):
    """Re-check group policy and the signature equation."""
    if not isinstance(group, dict) or group.get("phase") != "sealed":
        raise ValueError("bad phase")
    message = _check_message(message)
    if not isinstance(signature, dict):
        raise ValueError("invalid signature")
    public = signature.get("public")
    commitment = signature.get("commitment")
    response = signature.get("response")
    epoch = signature.get("epoch")
    if type(public) is not int or type(commitment) is not int or type(response) is not int:
        raise ValueError("invalid signature")
    if type(epoch) is not int:
        raise ValueError("invalid signature")
    if not (1 <= public < _P and 1 <= commitment < _P):
        raise ValueError("invalid signature")
    if not (0 <= response < _Q):
        raise ValueError("invalid signature")
    if public not in [member["public"] for member in group["members"]]:
        return False
    challenge = _challenge(commitment, message, epoch, group["public"])
    return pow(_G, response, _P) == commitment * pow(public, challenge, _P) % _P


def revoke(group, label):
    """Stage five: permanently withdraw one member from the sealed group."""
    if not isinstance(group, dict) or group.get("phase") != "sealed":
        raise ValueError("bad phase")
    label = _check_label(label)
    entry = None
    for member in group["members"]:
        if member["label"] == label:
            entry = member
            break
    if entry is None:
        raise ValueError("unknown member")
    if entry["public"] in group["revoked"]:
        raise ValueError("already revoked")
    revoked = dict(group)
    revoked["revoked"] = group["revoked"] + [entry["public"]]
    return revoked


def rotate_epoch(group):
    """Stage six: advance the generation so every older signature expires."""
    if not isinstance(group, dict) or group.get("phase") != "sealed":
        raise ValueError("bad phase")
    if group["epoch"] >= _MAX_EPOCH:
        raise ValueError("epoch exhausted")
    rotated = dict(group)
    rotated["epoch"] = group["epoch"] + 1
    return rotated


def encode_signature(signature):
    """Render a signature as one fixed width canonical record."""
    if not isinstance(signature, dict):
        raise ValueError("invalid signature")
    public = signature.get("public")
    commitment = signature.get("commitment")
    response = signature.get("response")
    epoch = signature.get("epoch")
    if type(public) is not int or not (1 <= public < _P):
        raise ValueError("invalid signature")
    if type(commitment) is not int or not (1 <= commitment < _P):
        raise ValueError("invalid signature")
    if type(response) is not int or not (0 <= response < _Q):
        raise ValueError("invalid signature")
    if type(epoch) is not int or not (1 <= epoch <= _MAX_EPOCH):
        raise ValueError("invalid signature")
    return "gsig1 %x %x %x %02x" % (public, commitment, response, epoch)


def decode_signature(text):
    """Parse one canonical record back into its four fields."""
    if not isinstance(text, str):
        raise ValueError("invalid signature")
    match = _SIGNATURE_TEXT.match(text)
    if match is None:
        raise ValueError("invalid signature")
    public = int(match.group(1), 16)
    commitment = int(match.group(2), 16)
    response = int(match.group(3), 16)
    epoch = int(match.group(4), 16)
    if not (1 <= public < _P):
        raise ValueError("invalid signature")
    if not (1 <= commitment < _P):
        raise ValueError("invalid signature")
    if not (0 <= response < _Q):
        raise ValueError("invalid signature")
    if not (1 <= epoch <= _MAX_EPOCH):
        raise ValueError("invalid signature")
    return {
        "public": public,
        "commitment": commitment,
        "response": response,
        "epoch": epoch,
    }