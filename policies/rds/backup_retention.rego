# METADATA
# title: RDS backup retention is too short
# description: |
#   Point-in-time restore only reaches back as far as backup_retention_period.
#   Ransomware or a bad migration noticed after the window is gone for good. A
#   value of 0 disables automated backups entirely. The minimum is
#   data.tfpp.rds_min_backup_days, default 7.
# scope: package
# related_resources:
#   - https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_WorkingWithAutomatedBackups.html
# custom:
#   id: TFPP-RDS-004
#   avd_id: TFPP-RDS-004
#   short_code: rds-backup-retention
#   provider: aws
#   service: rds
#   severity: MEDIUM
#   recommended_action: Set backup_retention_period to at least 7 days.
#   input:
#     selector:
#       - type: json
package tfpp.rds.backup_retention

import rego.v1

import data.lib.tfpp.plan
import data.lib.tfpp.rds

default min_days := 7

min_days := data.tfpp.rds_min_backup_days

deny contains res if {
	some r in rds.storage_owners
	days := plan.after(r).backup_retention_period
	is_number(days)
	days < min_days
	res := plan.result(rego.metadata.chain(), sprintf("backup_retention_period is %d, minimum is %d", [days, min_days]), r)
}

# aws_db_instance leaves it computed when unset; the API default is 1 day.
deny contains res if {
	some r in rds.storage_owners
	plan.unknown(r, "backup_retention_period")
	not referenced(r)
	res := plan.result(rego.metadata.chain(), sprintf("backup_retention_period not set, AWS default is 1 day, minimum is %d", [min_days]), r)
}

# Unknown because it comes from another resource or a variable, not because it
# was left out. Can't judge it at plan time.
referenced(r) if {
	cfg := plan.config_resources[plan.config_address(r)]
	cfg.expressions.backup_retention_period
}
