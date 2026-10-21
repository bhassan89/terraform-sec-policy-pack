# METADATA
# title: EKS secrets are not envelope encrypted with KMS
# description: |
#   Without an encryption_config for the "secrets" resource, Kubernetes secrets
#   sit in etcd protected only by the EBS encryption AWS applies to the control
#   plane. Envelope encryption with a customer managed key adds a second layer
#   and lets you revoke access by disabling the key.
# scope: package
# related_resources:
#   - https://docs.aws.amazon.com/eks/latest/userguide/enable-kms.html
# custom:
#   id: TFPP-EKS-002
#   avd_id: TFPP-EKS-002
#   short_code: eks-secrets-encryption
#   provider: aws
#   service: eks
#   severity: HIGH
#   recommended_action: Add an encryption_config block with resources = ["secrets"] and a KMS key ARN.
#   input:
#     selector:
#       - type: json
package tfpp.eks.secrets_encryption

import rego.v1

import data.lib.tfpp.plan

encrypts_secrets(r) if {
	some ec in plan.after(r).encryption_config
	"secrets" in ec.resources
}

deny contains res if {
	some r in plan.resources("aws_eks_cluster")
	not encrypts_secrets(r)
	res := plan.result(rego.metadata.chain(), "no encryption_config covering secrets", r)
}
