package tfpp.rds.backup_retention_test

import rego.v1

import data.lib.tfpp.testing as t
import data.tfpp.rds.backup_retention as check

db(days) := t.plan([t.change("aws_db_instance", "db", {"engine": "postgres", "backup_retention_period": days})], [])

test_short if {
	some r in check.deny with input as db(1)
	r.id == "TFPP-RDS-004"
	r.msg == "aws_db_instance.db: backup_retention_period is 1, minimum is 7"
}

test_disabled if {
	count(check.deny) == 1 with input as db(0)
}

test_enough if {
	count(check.deny) == 0 with input as db(7)
}

test_min_from_data if {
	count(check.deny) == 1 with input as db(7) with data.tfpp.rds_min_backup_days as 14
}

test_unset_uses_aws_default if {
	inp := t.plan([t.change_unknown("aws_db_instance", "db", {"engine": "postgres"}, ["backup_retention_period"])], [])
	count(check.deny) == 1 with input as inp
}

test_unknown_from_variable_skipped if {
	inp := t.plan(
		[t.change_unknown("aws_db_instance", "db", {"engine": "postgres"}, ["backup_retention_period"])],
		[t.config("aws_db_instance", "db", {"backup_retention_period": ["var.retention"]})],
	)
	count(check.deny) == 0 with input as inp
}
