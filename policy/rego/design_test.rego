package complyd.design_test

import rego.v1

import data.complyd.design

good := {
	"data_classification": "confidential",
	"components": [{"name": "api", "internet_facing": true, "boundary_protection": "waf", "users": true, "auth": {"mfa": true, "unique_identities": true}, "logging": {"enabled": true, "retention_days": 365}, "service_account_scope": "scoped"}],
	"data_stores": [{"name": "db", "encrypted_at_rest": true}],
	"flows": [{"from": "api", "to": "db", "encrypted": true}],
}

test_compliant_design_allowed if {
	design.allow with input as good
}

test_missing_mfa_denied if {
	bad := json.patch(good, [{"op": "replace", "path": "/components/0/auth/mfa", "value": false}])
	r := design.deny with input as bad
	{v.rule | some v in r} == {"DES-MFA"}
}

test_unencrypted_flow_denied_for_sensitive_data if {
	bad := json.patch(good, [{"op": "replace", "path": "/flows/0/encrypted", "value": false}])
	r := design.deny with input as bad
	some v in r
	v.controls == ["SC-8", "SC-8(1)"]
}

test_unencrypted_flow_allowed_for_public_data if {
	pub := json.patch(good, [{"op": "replace", "path": "/flows/0/encrypted", "value": false}, {"op": "replace", "path": "/data_classification", "value": "public"}])
	design.allow with input as pub
}

test_short_retention_denied if {
	bad := json.patch(good, [{"op": "replace", "path": "/components/0/logging/retention_days", "value": 30}])
	r := design.deny with input as bad
	some v in r
	v.rule == "DES-RETENTION"
}

test_missing_retention_denied if {
	bad := json.patch(good, [{"op": "remove", "path": "/components/0/logging/retention_days"}])
	r := design.deny with input as bad
	some v in r
	v.rule == "DES-RETENTION"
}
