"""Public contract tests for slsa provenance chain verification."""

from __future__ import annotations

import hashlib

import pytest

from slsa import (
    advance_verify,
    canonical_record,
    chain_linked,
    check_level,
    open_verify,
    record_digest,
    verify_chain,
    verify_signature,
)

KEY = "aa" * 32
BUILDER = "https://ci.example/builders/release"
BUILD_TYPE = "https://slsa.dev/provenance/v1"
SOURCE = "git+https://github.com/acme/app@refs/heads/main"
D1 = "b1" * 32
D2 = "c2" * 32
D3 = "d3" * 32


def record(level=2, builder=BUILDER, materials=None, subjects=None, key=KEY, build_type=BUILD_TYPE):
    materials = materials or [{"uri": "git+https://github.com/acme/app@" + D1, "digest": D1}]
    subjects = subjects or [{"name": "app.tar.gz", "digest": D2}]
    body = {
        "builder": builder,
        "build_type": build_type,
        "source": SOURCE,
        "level": level,
        "materials": materials,
        "subjects": subjects,
    }
    lines = [
        body["builder"],
        body["build_type"],
        body["source"],
        str(body["level"]),
        ";".join(sorted(item["uri"] + "=" + item["digest"] for item in materials)),
        ";".join(sorted(item["name"] + "=" + item["digest"] for item in subjects)),
    ]
    body["signature"] = hashlib.sha256(("\n".join(lines) + "|" + key).encode("utf-8")).hexdigest()
    return body


def policy(min_level=1, source="git+https://github.com/acme/*"):
    return {
        "builders": (BUILDER,),
        "build_type": BUILD_TYPE,
        "source": source,
        "min_level": min_level,
        "key": KEY,
    }


def two_step():
    first = record(subjects=[{"name": "lib", "digest": D2}])
    second = record(materials=[{"uri": "artifact:" + D2, "digest": D2}],
                    subjects=[{"name": "app", "digest": D3}])
    return [first, second]


def test_canonical_form_sorts_and_covers_build_type() -> None:
    body = record()
    assert canonical_record(body).split("\n")[1] == BUILD_TYPE
    shuffled = record(materials=[{"uri": "z", "digest": D3}, {"uri": "a", "digest": D1}])
    reordered = dict(shuffled, materials=list(reversed(shuffled["materials"])))
    assert canonical_record(shuffled).split("\n")[4] == canonical_record(reordered).split("\n")[4]
    other = record(build_type="https://slsa.dev/provenance/v0")
    assert record_digest(other) != record_digest(body)


def test_level_floor_and_builder_identity() -> None:
    assert check_level(record(level=2), policy(min_level=1)) is True
    assert check_level(record(level=2), policy(min_level=2)) is True
    assert check_level(record(level=1), policy(min_level=2)) is False
    with pytest.raises(ValueError):
        check_level(record(level=5), policy())
    bad = record(builder="https://ci.example/builders/other")
    assert verify_chain(policy(), [bad])["reason"] == "identity_mismatch"
    assert verify_chain(policy(), two_step())["verdict"] == "accept"


def test_chain_must_link_through_material_digests() -> None:
    chain = two_step()
    assert chain_linked(chain) is True
    broken = [chain[0], record(materials=[{"uri": "x", "digest": D1}],
                               subjects=[{"name": "app", "digest": D3}])]
    assert chain_linked(broken) is False
    swapped = [chain[0], record(materials=[{"uri": "x", "digest": D3}],
                                subjects=[{"name": "app", "digest": D2}])]
    assert chain_linked(swapped) is False
    with pytest.raises(ValueError):
        chain_linked([])


def test_duplicate_material_digests_are_rejected() -> None:
    duplicated = record(materials=[{"uri": "a", "digest": D1}, {"uri": "b", "digest": D1}])
    assert verify_chain(policy(), [duplicated]) == {
        "verdict": "none",
        "stage": "structure",
        "reason": "bad_structure",
        "records": 0,
        "builder": BUILDER,
        "level": 0,
    }


def test_verification_walks_every_stage() -> None:
    chain = two_step()
    assert verify_chain(policy(), chain) == {
        "verdict": "accept",
        "stage": "verdict",
        "reason": "",
        "records": 2,
        "builder": BUILDER,
        "level": 2,
    }
    assert verify_signature(chain[0], KEY) is True
    tampered = dict(chain[0])
    sig = tampered["signature"]
    tampered["signature"] = sig[:32] + ("0" * 32 if sig[32:] != "0" * 32 else "1" * 32)
    assert verify_signature(tampered, KEY) is False
    with pytest.raises(ValueError):
        verify_signature(chain[0], "not-a-key")
    session = open_verify(policy(), chain)
    with pytest.raises(ValueError):
        advance_verify(session, "structure")
    assert session["stage"] == "ingest"
