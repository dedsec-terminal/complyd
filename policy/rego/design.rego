# Design-phase validation of a declarative architecture description (architecture.json).
# These are design-time assertions: they show the design meets baseline requirements
# before code exists; implementation must still be verified (e.g. by terraform.rego).
package complyd.design

import rego.v1

sensitive_classes := {"confidential", "restricted", "cui"}

sensitive if input.data_classification in sensitive_classes

deny contains v if {
	some c in input.components
	c.internet_facing
	not c.boundary_protection
	v := violation("DES-BOUNDARY", ["SC-7"], c.name, "internet-facing component has no declared boundary protection (WAF / gateway)")
}

deny contains v if {
	some c in input.components
	c.users
	not c.auth.mfa
	v := violation("DES-MFA", ["IA-2(1)", "IA-2(2)"], c.name, "user-facing component does not require multi-factor authentication")
}

deny contains v if {
	some c in input.components
	c.users
	not c.auth.unique_identities
	v := violation("DES-UNIQUE-ID", ["IA-2"], c.name, "users are not uniquely identified (shared accounts)")
}

deny contains v if {
	sensitive
	some f in input.flows
	not f.encrypted
	v := violation("DES-TRANSIT", ["SC-8", "SC-8(1)"], sprintf("%s -> %s", [f.from, f.to]), "data flow carrying sensitive data is not encrypted in transit")
}

deny contains v if {
	sensitive
	some s in input.data_stores
	not s.encrypted_at_rest
	v := violation("DES-AT-REST", ["SC-28", "SC-28(1)"], s.name, "data store holding sensitive data is not encrypted at rest")
}

deny contains v if {
	some c in input.components
	not c.logging.enabled
	v := violation("DES-LOGGING", ["AU-2", "AU-12"], c.name, "component does not emit security event logs")
}

deny contains v if {
	some c in input.components
	c.logging.enabled
	not retention_ok(c)
	v := violation("DES-RETENTION", ["AU-11"], c.name, sprintf("log retention %v is missing or below the %d-day minimum", [object.get(c.logging, "retention_days", "unset"), data_min_retention]))
}

default data_min_retention := 90

# A missing or non-numeric retention value is treated as non-compliant.
retention_ok(c) if {
	is_number(c.logging.retention_days)
	c.logging.retention_days >= data_min_retention
}

deny contains v if {
	some c in input.components
	c.service_account_scope == "admin"
	v := violation("DES-LEAST-PRIV", ["AC-6"], c.name, "service account is granted administrative scope")
}

violation(id, controls, target, msg) := {"rule": id, "target": target, "controls": controls, "message": msg}

default allow := false

allow if count(deny) == 0
