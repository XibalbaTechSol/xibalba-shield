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
from .keyring import (
    KEY_STATES,
    KeyringEntry,
    KeyringError,
    MeshKeyring,
    keyring_from_dict,
    load_keyring,
    load_keyring_from_env,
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
from .opa import MeshOpaError, MeshOpaMatch, MeshOpaPolicy, MeshRuleProvider, overlay_rego
from .policy import bundle_exemplars, bundle_facts, mesh_namespace, mesh_overlay

__all__ = [
    "BundleCache",
    "BundleVerification",
    "CompiledDescriptor",
    "ConsentPolicy",
    "DescriptorBackend",
    "DescriptorCompiler",
    "KEY_STATES",
    "KeyringEntry",
    "KeyringError",
    "MeshClient",
    "MeshClientConfig",
    "MeshClientError",
    "MeshKeyring",
    "MeshOpaError",
    "MeshOpaMatch",
    "MeshOpaPolicy",
    "MeshOutbox",
    "MeshRuleProvider",
    "SHAREABLE_SCOPES_V1",
    "SimulatedDescriptorBackend",
    "Triple",
    "action_class_for_rule",
    "bundle_exemplars",
    "bundle_facts",
    "bundle_semantics",
    "control_zone_for_severity",
    "epistemic_class_for_sources",
    "fleet_membership_triples",
    "keyring_from_dict",
    "load_keyring",
    "load_keyring_from_env",
    "match_descriptor",
    "memory_record_triples",
    "mesh_namespace",
    "mesh_overlay",
    "overlay_rego",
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
