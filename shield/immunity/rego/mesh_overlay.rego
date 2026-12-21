package shield.mesh.overlay

import rego.v1

# Mesh matching, evaluated by OPA.
#
# Input is one content-free BehaviorDescriptor document (the same shape
# `shield.immunity.bundle.descriptor_tokens` reads). Facts live under
# `data.shield.mesh.bundles.<bundle_id>` and are installed only from bundles that
# the endpoint already verified and accepted; this package never sees raw
# telemetry and never writes anything.
#
# This package only decides WHICH rule matched. It deliberately returns no
# composite verdict: `shield.immunity.policy.mesh_overlay` owns the precedence
# invariants (never weaken deny/contain, never allow, contain deferred to
# escalate), so there is exactly one implementation of them.
#
# Exact matching mirrors `shield.immunity.bundle.rule_matches`, field for field.
# Opt-in fuzzy matching stays in Python for now: it needs the weighted token
# model, and an unproven similarity score does not belong on the hot path.

default matched := false

severity_rank := {
	"informational": 0,
	"low": 1,
	"medium": 2,
	"high": 3,
	"critical": 4,
}

descriptor := input

# A criterion matches when the rule does not declare it, or declares it equal.
field_matches(match, key, value) if {
	not key in object.keys(match)
}

field_matches(match, key, value) if {
	match[key] == value
}

subset_of(required, available) if {
	every item in required {
		item in available
	}
}

rule_matches(match) if {
	field_matches(match, "behavior_class", descriptor.behavior_class)
	field_matches(match, "agent_kind", descriptor.agent.kind)
	field_matches(match, "tool_class", descriptor.agent.tool_class)
	field_matches(match, "taint_source", descriptor.taint.source)
	field_matches(match, "taint_sink", descriptor.taint.sink)
	field_matches(match, "dest_class", descriptor.flow.dest_class)
	subset_of(object.get(match, "capabilities_all", []), object.get(descriptor, "capabilities", []))
	subset_of(object.get(match, "target_classes_all", []), object.get(descriptor, "target_classes", []))
}

candidates contains candidate if {
	some bundle_id, bundle in data.shield.mesh.bundles
	some rule_id, rule in bundle.rules
	rule_matches(rule.match)
	candidate := {
		"bundle_id": bundle_id,
		"rule_id": rule_id,
		"action": rule.action,
		"severity": rule.severity,
		"confidence": rule.confidence,
	}
}

# Highest severity, then highest confidence; rule_id only breaks an exact tie so
# the answer is deterministic regardless of OPA's object iteration order.
score(candidate) := severity_rank[object.get(candidate, "severity", "informational")] * 10 + candidate.confidence

top_score := max([score(candidate) | some candidate in candidates])

rule := candidate if {
	some candidate in candidates
	score(candidate) == top_score
	candidate.rule_id == min([c.rule_id | some c in candidates; score(c) == top_score])
}

matched if {
	count(candidates) > 0
}
