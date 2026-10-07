package tfpp.eks.secrets_encryption_test

import rego.v1

import data.lib.tfpp.testing as t
import data.tfpp.eks.secrets_encryption as check

cluster(after) := t.plan([t.change("aws_eks_cluster", "c", after)], [])

test_no_encryption_config if {
	t.ids(check.deny) == {"TFPP-EKS-002"} with input as cluster({"encryption_config": []})
}

test_missing_attribute if {
	count(check.deny) == 1 with input as cluster({})
}

test_encryption_config_without_secrets if {
	count(check.deny) == 1 with input as cluster({"encryption_config": [{"resources": [], "provider": [{"key_arn": "k"}]}]})
}

test_secrets_encrypted if {
	count(check.deny) == 0 with input as cluster({"encryption_config": [{"resources": ["secrets"], "provider": [{"key_arn": "k"}]}]})
}
