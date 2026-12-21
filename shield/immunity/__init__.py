"""Shield Mesh endpoint-side primitives (immunity descriptors and consent)."""

from .antibody import sign_antibody, verify_antibody_signature
from .bundle import sign_bundle, verify_bundle_signature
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
    "sign_antibody",
    "sign_bundle",
    "verify_antibody_signature",
    "verify_bundle_signature",
]
