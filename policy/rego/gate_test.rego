package complyd.gate_test

import rego.v1

import data.complyd.gate

pol := {"gate": {"fail_on_severity": ["critical"], "fail_on_kev": true, "fail_on_malicious": true, "count_unresolved_versions": true}}

finding(sev, kev, mal) := {"id": "f1", "display_id": "CVE-1", "status": "open", "severity": sev, "kev": kev, "malicious": mal, "package": {"name": "x", "version": "1.0.0", "resolved": true}}

test_clean_report_allows if {
	gate.allow with input as {"scan": {"status": "complete"}, "findings": [finding("medium", null, false)], "gate": {"pass": true}}
		with data.complyd.policy as pol
}

test_critical_denied if {
	r := gate.deny with input as {"scan": {"status": "complete"}, "findings": [finding("critical", null, false)]}
		with data.complyd.policy as pol
	some v in r
	v.rule == "severity"
}

test_kev_denied_even_when_high if {
	r := gate.deny with input as {"scan": {"status": "complete"}, "findings": [finding("high", {"cve": "CVE-1"}, false)]}
		with data.complyd.policy as pol
	{v.rule | some v in r} == {"kev"}
}

test_malicious_denied if {
	r := gate.deny with input as {"scan": {"status": "complete"}, "findings": [finding("low", null, true)]}
		with data.complyd.policy as pol
	some v in r
	v.rule == "malicious_package"
}

test_incomplete_scan_fails_closed if {
	not gate.allow with input as {"scan": {"status": "incomplete"}, "findings": []}
		with data.complyd.policy as pol
}

test_resolved_findings_ignored if {
	f := object.union(finding("critical", null, false), {"status": "resolved"})
	gate.allow with input as {"scan": {"status": "complete"}, "findings": [f]}
		with data.complyd.policy as pol
}

test_parity_detects_disagreement if {
	not gate.parity with input as {"scan": {"status": "complete"}, "findings": [finding("critical", null, false)], "gate": {"pass": true}}
		with data.complyd.policy as pol
}

test_overdue_denied if {
	f := object.union(finding("medium", null, false), {"sla_state": "overdue"})
	r := gate.deny with input as {"scan": {"status": "complete"}, "findings": [f]}
		with data.complyd.policy as object.union(pol, {"gate": object.union(pol.gate, {"fail_on_overdue": true})})
	some v in r
	v.rule == "overdue"
}
