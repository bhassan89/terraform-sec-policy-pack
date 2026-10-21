package tfpp.eks.public_endpoint_test

import rego.v1

import data.lib.tfpp.testing as t
import data.tfpp.eks.public_endpoint as check

cluster(vpc) := t.plan([t.change("aws_eks_cluster", "c", {"vpc_config": [vpc]})], [])

test_open_cidr if {
	t.ids(check.deny) == {"TFPP-EKS-001"} with input as cluster({"endpoint_public_access": true, "public_access_cidrs": ["10.0.0.0/8", "0.0.0.0/0"]})
}

test_ipv6_open_cidr if {
	count(check.deny) == 1 with input as cluster({"endpoint_public_access": true, "public_access_cidrs": ["::/0"]})
}

test_cidrs_unset_defaults_open if {
	count(check.deny) == 1 with input as cluster({"endpoint_public_access": true})
}

test_public_access_unset_defaults_public if {
	count(check.deny) == 1 with input as cluster({"public_access_cidrs": ["0.0.0.0/0"]})
}

test_restricted_cidrs if {
	count(check.deny) == 0 with input as cluster({"endpoint_public_access": true, "public_access_cidrs": ["203.0.113.0/24"]})
}

# AWS still reports 0.0.0.0/0 for a private-only endpoint; it doesn't matter
test_private_endpoint if {
	count(check.deny) == 0 with input as cluster({"endpoint_public_access": false, "public_access_cidrs": ["0.0.0.0/0"]})
}
