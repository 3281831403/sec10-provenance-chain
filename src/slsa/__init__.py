"""Public interface, re-exported from the implementation module."""

from .chain import (
    VERSION,
    STAGES,
    MAX_RECORDS,
    MAX_MATERIALS,
    MAX_LEVEL,
    canonical_record,
    record_digest,
    check_level,
    verify_signature,
    chain_linked,
    open_verify,
    advance_verify,
    verify_chain,
)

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