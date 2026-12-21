"""Shield Mesh endpoint-side primitives: descriptors, consent, bundles, policy, client."""

from .antibody import sign_antibody, verify_antibody_signature
from .bundle import (
    BundleCache,
    BundleVerification,
    match_descriptor,
    sign_bundle,
    verify_bundle,
    verify_bundle_document,
    verify_bundle_signature,
)
from .client import MeshClient, MeshClientConfig, MeshClientError, MeshOutbox
from .consent import ConsentPolicy, SHAREABLE_SCOPES_V1, pseudonymize_identifier
from .descriptor import (
    CompiledDescriptor,
    DescriptorBackend,
    DescriptorCompiler,
    SimulatedDescriptorBackend,
)
from .ontology import (
    Triple,
    action_class_for_rule,
    bundle_semantics,
    control_zone_for_severity,
    epistemic_class_for_sources,
    fleet_membership_triples,
    memory_record_triples,
    tenant_iri,
    to_turtle,
    visibility_scope_for_consent,
)
from .policy import bundle_facts, mesh_namespace, mesh_overlay

__all__ = [
    "BundleCache",
    "BundleVerification",
    "CompiledDescriptor",
    "ConsentPolicy",
    "DescriptorBackend",
    "DescriptorCompiler",
    "MeshClient",
    "MeshClientConfig",
    "MeshClientError",
    "MeshOutbox",
    "SHAREABLE_SCOPES_V1",
    "SimulatedDescriptorBackend",
    "Triple",
    "action_class_for_rule",
    "bundle_facts",
    "bundle_semantics",
    "control_zone_for_severity",
    "epistemic_class_for_sources",
    "fleet_membership_triples",
    "match_descriptor",
    "memory_record_triples",
    "mesh_namespace",
    "mesh_overlay",
    "pseudonymize_identifier",
    "sign_antibody",
    "sign_bundle",
    "tenant_iri",
    "to_turtle",
    "verify_antibody_signature",
    "verify_bundle",
    "verify_bundle_document",
    "verify_bundle_signature",
    "visibility_scope_for_consent",
]
