# METADATA
# title: EKS API endpoint is public to the whole internet
# description: |
#   endpoint_public_access defaults to true and public_access_cidrs defaults to
#   0.0.0.0/0, so a cluster with no vpc_config tuning exposes its Kubernetes API
#   to everyone. Authentication still applies, but a leaked kubeconfig or an API
#   server CVE is then reachable from anywhere.
# scope: package
# related_resources:
#   - https://docs.aws.amazon.com/eks/latest/userguide/cluster-endpoint.html
# custom:
#   id: TFPP-EKS-001
#   avd_id: TFPP-EKS-001
#   short_code: eks-public-endpoint
#   provider: aws
#   service: eks
#   severity: HIGH
#   recommended_action: Set endpoint_public_access = false, or restrict public_access_cidrs to known ranges.
#   input:
#     selector:
#       - type: json
package tfpp.eks.public_endpoint

import rego.v1

import data.lib.tfpp.plan

open_cidrs := {"0.0.0.0/0", "::/0"}

public(vpc) if vpc.endpoint_public_access == true

# not set in config: AWS default is public
public(vpc) if not has_key(vpc, "endpoint_public_access")

public(vpc) if vpc.endpoint_public_access == null

has_key(o, k) if {
	o[k] = _
}

deny contains res if {
	some r in plan.resources("aws_eks_cluster")
	vpc := plan.block(r, "vpc_config")
	public(vpc)
	some cidr in object.get(vpc, "public_access_cidrs", [])
	cidr in open_cidrs
	res := plan.result(rego.metadata.chain(), sprintf("public API endpoint allows %s", [cidr]), r)
}

# public_access_cidrs left unset shows up as unknown in the plan and AWS fills
# in 0.0.0.0/0.
deny contains res if {
	some r in plan.resources("aws_eks_cluster")
	vpc := plan.block(r, "vpc_config")
	public(vpc)
	count(object.get(vpc, "public_access_cidrs", [])) == 0
	res := plan.result(rego.metadata.chain(), "public API endpoint with no public_access_cidrs, AWS defaults to 0.0.0.0/0", r)
}
