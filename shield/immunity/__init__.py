"""Shield Mesh endpoint-side primitives (immunity descriptors and consent)."""

from .consent import ConsentPolicy, SHAREABLE_SCOPES_V1, pseudonymize_identifier
from .descriptor import (
    CompiledDescriptor,
    DescriptorBackend,
    DescriptorCompiler,
    SimulatedDescriptorBackend,
)

__all__ = [
    "CompiledDescriptor",
    "ConsentPolicy",
    "DescriptorBackend",
    "DescriptorCompiler",
    "SHAREABLE_SCOPES_V1",
    "SimulatedDescriptorBackend",
    "pseudonymize_identifier",
]
