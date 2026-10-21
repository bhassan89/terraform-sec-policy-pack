package tfpp.eks.version_test

import rego.v1

import data.lib.tfpp.testing as t
import data.tfpp.eks.version as check

cluster(v) := t.plan([t.change("aws_eks_cluster", "c", {"version": v})], [])

test_old_minor if {
	t.ids(check.deny) == {"TFPP-EKS-004"} with input as cluster("1.29")
}

# 1.9 is older than 1.33 even though "1.9" > "1.33" as a string
test_compares_numbers_not_strings if {
	count(check.deny) == 1 with input as cluster("1.9")
}

test_minimum_is_fine if {
	count(check.deny) == 0 with input as cluster("1.33")
}

test_newer if {
	count(check.deny) == 0 with input as cluster("1.35")
}

test_unset_version if {
	count(check.deny) == 0 with input as cluster(null)
}

test_min_from_data if {
	count(check.deny) == 1 with input as cluster("1.34") with data.tfpp.eks_min_version as "1.35"
}
