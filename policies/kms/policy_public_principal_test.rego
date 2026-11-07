package tfpp.kms.policy_public_principal_test

import rego.v1

import data.lib.tfpp.testing as t
import data.tfpp.kms.policy_public_principal as check

doc(stmts) := json.marshal({"Version": "2012-10-17", "Statement": stmts})

root := {"Sid": "Root", "Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111122223333:root"}, "Action": "kms:*", "Resource": "*"}

anyone := {"Sid": "Anyone", "Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "kms:Decrypt", "Resource": "*"}

test_key_policy_wildcard if {
	inp := t.plan([t.change("aws_kms_key", "k", {"policy": doc([root, anyone])})], [])
	some r in check.deny with input as inp
	r.id == "TFPP-KMS-002"
	r.msg == "aws_kms_key.k: statement Anyone allows Principal * with no condition"
}

test_separate_key_policy_resource if {
	inp := t.plan([t.change("aws_kms_key_policy", "p", {"policy": doc([anyone])})], [])
	count(check.deny) == 1 with input as inp
}

test_scoped_by_caller_account if {
	scoped := object.union(anyone, {"Condition": {"StringEquals": {"kms:CallerAccount": "111122223333"}}})
	inp := t.plan([t.change("aws_kms_key", "k", {"policy": doc([root, scoped])})], [])
	count(check.deny) == 0 with input as inp
}

test_root_only if {
	count(check.deny) == 0 with input as t.plan([t.change("aws_kms_key", "k", {"policy": doc([root])})], [])
}

# no policy means the default key policy, which only trusts the account
test_default_policy if {
	inp := t.plan([t.change_unknown("aws_kms_key", "k", {}, ["policy"])], [])
	count(check.deny) == 0 with input as inp
}
