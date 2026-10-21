# METADATA
# title: RDS IAM database authentication is off
# description: |
#   With IAM authentication, applications get short-lived tokens from their IAM
#   role instead of a long-lived password in a secret or environment variable,
#   and access shows up in CloudTrail. Only checked for MySQL, MariaDB and
#   PostgreSQL engines, which support it.
# scope: package
# related_resources:
#   - https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/UsingWithRDS.IAMDBAuth.html
# custom:
#   id: TFPP-RDS-005
#   avd_id: TFPP-RDS-005
#   short_code: rds-iam-auth
#   provider: aws
#   service: rds
#   severity: LOW
#   recommended_action: Set iam_database_authentication_enabled = true and grant rds-db:connect to the application role.
#   input:
#     selector:
#       - type: json
package tfpp.rds.iam_auth

import rego.v1

import data.lib.tfpp.plan
import data.lib.tfpp.rds

supported_engines := {"mysql", "mariadb", "postgres", "aurora-mysql", "aurora-postgresql"}

deny contains res if {
	some r in rds.storage_owners
	plan.after(r).engine in supported_engines
	not plan.unknown(r, "iam_database_authentication_enabled")
	not plan.is_true(r, "iam_database_authentication_enabled")
	res := plan.result(rego.metadata.chain(), "iam_database_authentication_enabled is not true", r)
}
