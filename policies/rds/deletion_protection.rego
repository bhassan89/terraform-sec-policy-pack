# METADATA
# title: RDS deletion protection is off
# description: |
#   Without deletion protection a terraform destroy, a renamed resource or a
#   compromised principal with rds:DeleteDBInstance removes the database in one
#   call. With skip_final_snapshot that is unrecoverable.
# scope: package
# related_resources:
#   - https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_DeleteInstance.html#USER_DeletionProtection
# custom:
#   id: TFPP-RDS-003
#   avd_id: TFPP-RDS-003
#   short_code: rds-deletion-protection
#   provider: aws
#   service: rds
#   severity: MEDIUM
#   recommended_action: Set deletion_protection = true.
#   input:
#     selector:
#       - type: json
package tfpp.rds.deletion_protection

import rego.v1

import data.lib.tfpp.plan
import data.lib.tfpp.rds

deny contains res if {
	some r in rds.storage_owners
	not plan.unknown(r, "deletion_protection")
	not plan.is_true(r, "deletion_protection")
	res := plan.result(rego.metadata.chain(), "deletion_protection is not true", r)
}
