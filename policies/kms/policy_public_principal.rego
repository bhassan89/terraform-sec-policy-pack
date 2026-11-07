# METADATA
# title: KMS key policy allows Principal "*" without a condition
# description: |
#   A key policy is the only thing that grants access to a KMS key; IAM
#   policies only work when the key policy delegates to the account. An Allow
#   with Principal "*" and no Condition lets any AWS account use the key, which
#   for a key protecting S3 or EBS data means anyone who can get the ciphertext
#   can decrypt it. Checked on aws_kms_key.policy and aws_kms_key_policy.
# scope: package
# related_resources:
#   - https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-overview.html
# custom:
#   id: TFPP-KMS-002
#   avd_id: TFPP-KMS-002
#   short_code: kms-policy-public-principal
#   provider: aws
#   service: kms
#   severity: CRITICAL
#   recommended_action: Grant the account root or named roles, or add a Condition on kms:CallerAccount or aws:PrincipalOrgID.
#   input:
#     selector:
#       - type: json
package tfpp.kms.policy_public_principal

import rego.v1

import data.lib.tfpp.iam
import data.lib.tfpp.plan

policy_types := ["aws_kms_key", "aws_kms_key_policy"]

deny contains res if {
	some t in policy_types
	some r in plan.resources(t)
	d := iam.doc(plan.after(r).policy)
	some i, s in iam.statements(d)
	iam.public_allow(s)
	res := plan.result(rego.metadata.chain(), sprintf("statement %s allows Principal * with no condition", [iam.sid(s, i)]), r)
}
