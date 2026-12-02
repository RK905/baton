"""Baton Python SDK — build, sign, verify and exchange handoff packets."""

from .packet import (
    SPEC_VERSION,
    PacketBuilder,
    canonicalize,
    hash_packet,
    new_packet_id,
    render_for_agent,
    verify_integrity,
)
from .client import BatonClient, BatonApiError

__all__ = [
    "SPEC_VERSION",
    "PacketBuilder",
    "canonicalize",
    "hash_packet",
    "new_packet_id",
    "render_for_agent",
    "verify_integrity",
    "BatonClient",
    "BatonApiError",
]
__version__ = "0.1.0"
