# METADATA
# title: EKS cluster runs an old Kubernetes version
# description: |
#   EKS gives each minor version about 14 months of standard support, then
#   charges for extended support and eventually upgrades the control plane for
#   you. Old versions also miss upstream security fixes. The minimum is set by
#   data.tfpp.eks_min_version and defaults to 1.33.
# scope: package
# related_resources:
#   - https://docs.aws.amazon.com/eks/latest/userguide/kubernetes-versions.html
# custom:
#   id: TFPP-EKS-004
#   avd_id: TFPP-EKS-004
#   short_code: eks-old-version
#   provider: aws
#   service: eks
#   severity: MEDIUM
#   recommended_action: Upgrade the cluster to a version in standard support.
#   input:
#     selector:
#       - type: json
package tfpp.eks.version

import rego.v1

import data.lib.tfpp.plan

default min_version := "1.33"

min_version := data.tfpp.eks_min_version

# "1.31" -> [1, 31]
parse(v) := [to_number(parts[0]), to_number(parts[1])] if {
	parts := split(v, ".")
	count(parts) >= 2
}

older(v, min) if {
	a := parse(v)
	b := parse(min)
	a[0] < b[0]
}

older(v, min) if {
	a := parse(v)
	b := parse(min)
	a[0] == b[0]
	a[1] < b[1]
}

# version unset means EKS picks the current default, which is fine
deny contains res if {
	some r in plan.resources("aws_eks_cluster")
	v := plan.after(r).version
	is_string(v)
	older(v, min_version)
	res := plan.result(rego.metadata.chain(), sprintf("Kubernetes %s is older than %s", [v, min_version]), r)
}
