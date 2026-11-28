# Infrastructure-as-code checks over a Terraform plan (terraform show -json plan.out).
# Each violation names the NIST SP 800-53 control it provides evidence against.
package complyd.terraform

import rego.v1

resources contains r if {
	some r in input.resource_changes
	some action in r.change.actions
	action in {"create", "update"}
}

admin_ports := {22, 3389}

deny contains v if {
	some r in resources
	r.type == "aws_security_group"
	some rule in r.change.after.ingress
	"0.0.0.0/0" in rule.cidr_blocks
	some port in admin_ports
	rule.from_port <= port
	rule.to_port >= port
	v := violation(r, "TF-SG-ADMIN-OPEN", ["SC-7", "CM-7"], sprintf("security group allows port %d from 0.0.0.0/0", [port]))
}

deny contains v if {
	some r in resources
	r.type == "aws_s3_bucket_public_access_block"
	some setting in ["block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"]
	not r.change.after[setting] == true
	v := violation(r, "TF-S3-PUBLIC", ["AC-3", "SC-7"], sprintf("public access block setting %s is not enabled", [setting]))
}

deny contains v if {
	some r in resources
	r.type == "aws_ebs_volume"
	not r.change.after.encrypted
	v := violation(r, "TF-EBS-UNENCRYPTED", ["SC-28"], "EBS volume is not encrypted at rest")
}

deny contains v if {
	some r in resources
	r.type == "aws_db_instance"
	not r.change.after.storage_encrypted
	v := violation(r, "TF-RDS-UNENCRYPTED", ["SC-28"], "database storage is not encrypted at rest")
}

deny contains v if {
	some r in resources
	r.type == "aws_db_instance"
	r.change.after.publicly_accessible == true
	v := violation(r, "TF-RDS-PUBLIC", ["SC-7"], "database instance is publicly accessible")
}

deny contains v if {
	some r in resources
	r.type in {"aws_iam_policy", "aws_iam_role_policy"}
	doc := json.unmarshal(r.change.after.policy)
	some stmt in as_array(doc.Statement)
	stmt.Effect == "Allow"
	"*" in as_array(stmt.Action)
	"*" in as_array(stmt.Resource)
	v := violation(r, "TF-IAM-WILDCARD", ["AC-6"], "IAM policy allows all actions on all resources")
}

as_array(x) := x if is_array(x)
as_array(x) := [x] if not is_array(x)

violation(r, id, controls, msg) := {"rule": id, "resource": r.address, "controls": controls, "message": msg}

default allow := false

allow if count(deny) == 0
