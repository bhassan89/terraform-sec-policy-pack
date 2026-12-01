# METADATA
# title: EKS control plane audit logging is incomplete
# description: |
#   Control plane logs are off by default. Without the api, audit and
#   authenticator streams there is no record of who called the Kubernetes API or
#   which IAM identity a request mapped to, which is most of what an incident
#   responder needs.
# scope: package
# related_resources:
#   - https://docs.aws.amazon.com/eks/latest/userguide/control-plane-logs.html
# custom:
#   id: TFPP-EKS-003
#   avd_id: TFPP-EKS-003
#   short_code: eks-control-plane-logging
#   provider: aws
#   service: eks
#   severity: MEDIUM
#   recommended_action: Set enabled_cluster_log_types to include api, audit and authenticator.
#   input:
#     selector:
#       - type: json
package tfpp.eks.control_plane_logging

import rego.v1

import data.lib.tfpp.plan

default required_log_types := {"api", "audit", "authenticator"}

required_log_types := {t | some t in data.tfpp.eks_required_log_types} if data.tfpp.eks_required_log_types

deny contains res if {
	some r in plan.resources("aws_eks_cluster")
	enabled := {t | some t in object.get(plan.after(r), "enabled_cluster_log_types", [])}
	missing := required_log_types - enabled
	count(missing) > 0
	res := plan.result(rego.metadata.chain(), sprintf("control plane log types missing: %s", [concat(", ", sort(missing))]), r)
}
