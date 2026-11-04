# METADATA
# title: S3 bucket policy allows Principal "*" without a condition
# description: |
#   An Allow statement with Principal "*" and no Condition grants the actions
#   to every AWS account and anonymous callers. The public access block stops
#   this from taking effect when block_public_policy is on, but the policy is
#   still a mistake waiting for the block to be removed.
# scope: package
# related_resources:
#   - https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html#access-control-block-public-access-policy-status
# custom:
#   id: TFPP-S3-004
#   avd_id: TFPP-S3-004
#   short_code: s3-policy-public-principal
#   provider: aws
#   service: s3
#   severity: CRITICAL
#   recommended_action: Name specific principals, or add a Condition such as aws:SourceVpce or aws:PrincipalOrgID.
#   input:
#     selector:
#       - type: json
package tfpp.s3.policy_public_principal

import rego.v1

import data.lib.tfpp.iam
import data.lib.tfpp.plan

deny contains res if {
	some r in plan.resources("aws_s3_bucket_policy")
	d := iam.doc(plan.after(r).policy)
	some i, s in iam.statements(d)
	iam.public_allow(s)
	res := plan.result(rego.metadata.chain(), sprintf("statement %s allows Principal * with no condition", [iam.sid(s, i)]), r)
}
