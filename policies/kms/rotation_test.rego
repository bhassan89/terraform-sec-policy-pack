package tfpp.kms.rotation_test

import rego.v1

import data.lib.tfpp.testing as t
import data.tfpp.kms.rotation as check

key(after) := t.plan([t.change("aws_kms_key", "k", after)], [])

test_disabled if {
	t.ids(check.deny) == {"TFPP-KMS-001"} with input as key({"enable_key_rotation": false, "customer_master_key_spec": "SYMMETRIC_DEFAULT"})
}

test_spec_unset if {
	count(check.deny) == 1 with input as key({"enable_key_rotation": null})
}

test_enabled if {
	count(check.deny) == 0 with input as key({"enable_key_rotation": true, "customer_master_key_spec": "SYMMETRIC_DEFAULT"})
}

test_asymmetric_skipped if {
	count(check.deny) == 0 with input as key({"enable_key_rotation": false, "customer_master_key_spec": "RSA_2048"})
}
