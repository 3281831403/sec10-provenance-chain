"""Slsa provenance chains: canonical records, builder identity, structure,
link continuity, signatures and the verification stage machine.
"""

from __future__ import annotations

import hashlib
import hmac
import re

VERSION = "1"
STAGES = ("ingest", "identity", "structure", "links", "signature", "verdict")
MAX_RECORDS = 8
MAX_MATERIALS = 8
MAX_LEVEL = 4
ERROR = "invalid provenance chain"
_HEX = set("0123456789abcdef")
_EMPTY = {
    "verdict": "none",
    "stage": "ingest",
    "reason": "malformed",
    "records": 0,
    "builder": None,
    "level": 0,
}


def _text(value):
    if not isinstance(value, str):
        raise ValueError(ERROR)
    return value


def _hex(value, size=64):
    if not isinstance(value, str) or len(value) != size:
        raise ValueError(ERROR)
    if set(value) - _HEX:
        raise ValueError(ERROR)
    return value


def _glob(pattern, value):
    expression = "".join(".*" if char == "*" else re.escape(char) for char in pattern)
    return re.fullmatch(expression, value) is not None


def _level(value):
    if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= MAX_LEVEL:
        raise ValueError(ERROR)
    return value


def _record(record):
    if not isinstance(record, dict):
        raise ValueError(ERROR)
    builder = _text(record.get("builder"))
    build_type = _text(record.get("build_type"))
    source = _text(record.get("source"))
    if not builder or not build_type or not source:
        raise ValueError(ERROR)
    level = _level(record.get("level"))
    materials = record.get("materials")
    if not isinstance(materials, (list, tuple)) or not 1 <= len(materials) <= MAX_MATERIALS:
        raise ValueError(ERROR)
    cooked_materials = []
    for item in materials:
        if not isinstance(item, dict):
            raise ValueError(ERROR)
        cooked_materials.append({"uri": _text(item.get("uri")), "digest": _hex(item.get("digest"))})
    subjects = record.get("subjects")
    if not isinstance(subjects, (list, tuple)) or not 1 <= len(subjects) <= MAX_MATERIALS:
        raise ValueError(ERROR)
    cooked_subjects = []
    for item in subjects:
        if not isinstance(item, dict):
            raise ValueError(ERROR)
        cooked_subjects.append({"name": _text(item.get("name")), "digest": _hex(item.get("digest"))})
    return {
        "builder": builder,
        "build_type": build_type,
        "source": source,
        "level": level,
        "materials": tuple(cooked_materials),
        "subjects": tuple(cooked_subjects),
        "signature": _hex(record.get("signature")),
    }


def _policy(policy):
    if not isinstance(policy, dict):
        raise ValueError(ERROR)
    builders = policy.get("builders")
    if not isinstance(builders, (list, tuple)) or not 1 <= len(builders) <= 4:
        raise ValueError(ERROR)
    cooked_builders = tuple(_text(item) for item in builders)
    build_type = _text(policy.get("build_type"))
    source = _text(policy.get("source"))
    min_level = _level(policy.get("min_level"))
    key = _hex(policy.get("key"))
    return {"builders": cooked_builders, "build_type": build_type,
            "source": source, "min_level": min_level, "key": key}


def canonical_record(record):
    """Return the canonical text of one provenance record."""
    cooked = _record(record)
    materials = sorted(cooked["materials"], key=lambda item: item["uri"])
    subjects = sorted(cooked["subjects"], key=lambda item: item["name"])
    material_line = ";".join(item["uri"] + "=" + item["digest"] for item in materials)
    subject_line = ";".join(item["name"] + "=" + item["digest"] for item in subjects)
    return "\n".join([
        cooked["builder"],
        cooked["build_type"],
        cooked["source"],
        str(cooked["level"]),
        material_line,
        subject_line,
    ])


def record_digest(record):
    """Return the SHA-256 of the canonical record."""
    return hashlib.sha256(canonical_record(record).encode("utf-8")).hexdigest()


def check_level(record, policy):
    """Return True when the record level satisfies the policy floor."""
    cooked_policy = _policy(policy)
    cooked = _record(record)
    return cooked["level"] >= cooked_policy["min_level"]


def verify_signature(record, key):
    """Return True only when the signature covers the whole canonical record."""
    cooked = _record(record)
    _hex(key)
    expected = hashlib.sha256((canonical_record(record) + "|" + key).encode("utf-8")).hexdigest()
    return hmac.compare_digest(cooked["signature"], expected)


def chain_linked(chain):
    """Return True when every record consumes the previous subject digest."""
    if not isinstance(chain, (list, tuple)) or not 1 <= len(chain) <= MAX_RECORDS:
        raise ValueError(ERROR)
    cooked = [_record(item) for item in chain]
    for index in range(1, len(cooked)):
        previous = {item["digest"] for item in cooked[index - 1]["subjects"]}
        current = {item["digest"] for item in cooked[index]["materials"]}
        if not previous & current:
            return False
    return True


def open_verify(policy, chain):
    """Open a verification in the ingest stage."""
    if not isinstance(chain, (list, tuple)) or not 1 <= len(chain) <= MAX_RECORDS:
        raise ValueError(ERROR)
    return {
        "stage": "ingest",
        "policy": _policy(policy),
        "chain": tuple(_record(item) for item in chain),
        "count": 0,
        "result": None,
    }


def advance_verify(session, stage):
    """Advance a verification exactly one stage."""
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError(ERROR)
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError(ERROR)
    current = STAGES.index(session["stage"])
    target = STAGES.index(stage)
    if target != current + 1:
        raise ValueError(ERROR)
    state = dict(session)
    state["stage"] = stage
    if stage == "identity":
        for record in state["chain"]:
            if not any(record["builder"] == item for item in state["policy"]["builders"]):
                raise ValueError(ERROR)
            if record["build_type"] != state["policy"]["build_type"]:
                raise ValueError(ERROR)
            if not _glob(state["policy"]["source"], record["source"]):
                raise ValueError(ERROR)
    elif stage == "structure":
        for record in state["chain"]:
            if not check_level(record, state["policy"]):
                raise ValueError(ERROR)
            material_digests = [item["digest"] for item in record["materials"]]
            subject_digests = [item["digest"] for item in record["subjects"]]
            if len(set(material_digests)) != len(material_digests):
                raise ValueError(ERROR)
            if len(set(subject_digests)) != len(subject_digests):
                raise ValueError(ERROR)
        state["count"] = len(state["chain"])
    elif stage == "links":
        if not chain_linked(state["chain"]):
            raise ValueError(ERROR)
    elif stage == "signature":
        for record in state["chain"]:
            if not verify_signature(record, state["policy"]["key"]):
                raise ValueError(ERROR)
    else:
        state["result"] = {
            "verdict": "accept",
            "records": state["count"],
            "builder": state["chain"][0]["builder"],
            "level": min(record["level"] for record in state["chain"]),
        }
    return state


def verify_chain(policy, chain):
    """Walk every stage and return one atomic provenance verdict."""
    result = dict(_EMPTY)
    try:
        session = open_verify(policy, chain)
    except ValueError:
        return result
    result["stage"] = "identity"
    result["reason"] = "identity_mismatch"
    try:
        session = advance_verify(session, "identity")
    except ValueError:
        return result
    result["builder"] = session["chain"][0]["builder"]
    result["stage"] = "structure"
    result["reason"] = "bad_structure"
    try:
        session = advance_verify(session, "structure")
    except ValueError:
        return result
    # The record count is fixed when the structure gate passes and must
    # survive every later failure.
    result["records"] = session["count"]
    result["stage"] = "links"
    result["reason"] = "broken_chain"
    try:
        session = advance_verify(session, "links")
    except ValueError:
        return result
    result["stage"] = "signature"
    result["reason"] = "bad_signature"
    try:
        session = advance_verify(session, "signature")
    except ValueError:
        return result
    result["stage"] = "verdict"
    result["reason"] = ""
    try:
        session = advance_verify(session, "verdict")
    except ValueError:
        return result
    result["verdict"] = "accept"
    result["records"] = session["result"]["records"]
    result["level"] = session["result"]["level"]
    return result


__all__ = [
    "VERSION",
    "STAGES",
    "MAX_RECORDS",
    "MAX_MATERIALS",
    "MAX_LEVEL",
    "canonical_record",
    "record_digest",
    "check_level",
    "verify_signature",
    "chain_linked",
    "open_verify",
    "advance_verify",
    "verify_chain",
]
