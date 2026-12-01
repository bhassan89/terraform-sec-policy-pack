package tfpp.eks.control_plane_logging_test

import rego.v1

import data.lib.tfpp.testing as t
import data.tfpp.eks.control_plane_logging as check

cluster(types) := t.plan([t.change("aws_eks_cluster", "c", {"enabled_cluster_log_types": types})], [])

test_no_logging if {
	t.ids(check.deny) == {"TFPP-EKS-003"} with input as cluster(null)
}

test_partial_logging_names_missing if {
	some r in check.deny with input as cluster(["api", "scheduler"])
	r.msg == "aws_eks_cluster.c: control plane log types missing: audit, authenticator"
}

test_required_logging if {
	count(check.deny) == 0 with input as cluster(["audit", "authenticator", "api"])
}

test_required_types_from_data if {
	count(check.deny) == 0 with input as cluster(["audit"]) with data.tfpp.eks_required_log_types as ["audit"]
}
