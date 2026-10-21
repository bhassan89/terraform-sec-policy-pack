# METADATA
# title: RDS storage is not encrypted
# description: |
#   storage_encrypted defaults to false. Unencrypted storage also means
#   unencrypted snapshots, and encryption can't be turned on for an existing
#   instance without a snapshot restore.
# scope: package
# related_resources:
#   - https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Overview.Encryption.html
# custom:
#   id: TFPP-RDS-001
#   avd_id: TFPP-RDS-001
#   short_code: rds-unencrypted
#   provider: aws
#   service: rds
#   severity: HIGH
#   recommended_action: Set storage_encrypted = true and kms_key_id to a customer managed key.
#   input:
#     selector:
#       - type: json
package tfpp.rds.storage_encrypted

import rego.v1

import data.lib.tfpp.plan
import data.lib.tfpp.rds

deny contains res if {
	some r in rds.storage_owners
	not plan.unknown(r, "storage_encrypted")
	not plan.is_true(r, "storage_encrypted")
	res := plan.result(rego.metadata.chain(), "storage_encrypted is not true", r)
}
