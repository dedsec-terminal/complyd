package complyd.terraform_test

import rego.v1

import data.complyd.terraform

rc(type, after) := {"address": sprintf("%s.example", [type]), "type": type, "change": {"actions": ["create"], "after": after}}

test_open_ssh_denied if {
	r := terraform.deny with input as {"resource_changes": [rc("aws_security_group", {"ingress": [{"from_port": 22, "to_port": 22, "cidr_blocks": ["0.0.0.0/0"]}]})]}
	some v in r
	v.rule == "TF-SG-ADMIN-OPEN"
}

test_https_from_internet_allowed if {
	terraform.allow with input as {"resource_changes": [rc("aws_security_group", {"ingress": [{"from_port": 443, "to_port": 443, "cidr_blocks": ["0.0.0.0/0"]}]})]}
}

test_unencrypted_storage_denied if {
	r := terraform.deny with input as {"resource_changes": [rc("aws_ebs_volume", {"encrypted": false}), rc("aws_db_instance", {"storage_encrypted": true, "publicly_accessible": false})]}
	{v.rule | some v in r} == {"TF-EBS-UNENCRYPTED"}
}

test_wildcard_iam_denied if {
	doc := json.marshal({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
	r := terraform.deny with input as {"resource_changes": [rc("aws_iam_policy", {"policy": doc})]}
	some v in r
	v.controls == ["AC-6"]
}

test_scoped_iam_allowed if {
	doc := json.marshal({"Statement": [{"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::b/*"}]})
	terraform.allow with input as {"resource_changes": [rc("aws_iam_policy", {"policy": doc})]}
}

test_deletes_ignored if {
	terraform.allow with input as {"resource_changes": [{"address": "aws_ebs_volume.old", "type": "aws_ebs_volume", "change": {"actions": ["delete"], "after": null}}]}
}

test_omitted_public_access_setting_denied if {
	r := terraform.deny with input as {"resource_changes": [rc("aws_s3_bucket_public_access_block", {"block_public_acls": true, "ignore_public_acls": true, "restrict_public_buckets": true})]}
	some v in r
	v.rule == "TF-S3-PUBLIC"
}
