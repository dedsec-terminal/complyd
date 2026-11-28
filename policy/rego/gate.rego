# Pre-deployment dependency gate.
# input: complyd scan report (complyd scan --json)
# data.complyd.policy: the resolved policy the scanner used (complyd scan --opa-data),
# so the JSON policy is the single source of truth for both engines.
package complyd.gate

import rego.v1

policy := data.complyd.policy

counted contains f if {
	some f in input.findings
	f.status != "resolved"
	counts_version(f)
}

counts_version(_) if policy.gate.count_unresolved_versions
counts_version(f) if f.package.resolved != false

deny contains v if {
	input.scan.status != "complete"
	v := {"rule": "scan_incomplete", "message": "scan incomplete: failing closed"}
}

deny contains v if {
	some f in counted
	f.severity in policy.gate.fail_on_severity
	v := {"rule": "severity", "finding": f.id, "message": sprintf("%s in %s@%s: %s severity", [f.display_id, f.package.name, f.package.version, f.severity])}
}

deny contains v if {
	policy.gate.fail_on_kev
	some f in counted
	is_object(f.kev)
	v := {"rule": "kev", "finding": f.id, "message": sprintf("%s in %s@%s: listed in CISA KEV", [f.display_id, f.package.name, f.package.version])}
}

deny contains v if {
	policy.gate.fail_on_malicious
	some f in counted
	f.malicious == true
	v := {"rule": "malicious_package", "finding": f.id, "message": sprintf("%s in %s@%s: known malicious package", [f.display_id, f.package.name, f.package.version])}
}

deny contains v if {
	policy.gate.fail_on_overdue
	some f in counted
	f.sla_state == "overdue"
	v := {"rule": "overdue", "finding": f.id, "message": sprintf("%s in %s@%s: past remediation due date", [f.display_id, f.package.name, f.package.version])}
}

default allow := false

allow if count(deny) == 0

# Parity: OPA and the scanner must reach the same decision.
default parity := false

parity if allow == input.gate.pass
