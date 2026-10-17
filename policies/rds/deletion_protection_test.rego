package tfpp.rds.deletion_protection_test

import rego.v1

import data.lib.tfpp.testing as t
import data.tfpp.rds.deletion_protection as check

test_off if {
	inp := t.plan([t.change("aws_db_instance", "db", {"engine": "mysql", "deletion_protection": false})], [])
	t.ids(check.deny) == {"TFPP-RDS-003"} with input as inp
}

test_cluster_off if {
	inp := t.plan([t.change("aws_rds_cluster", "c", {"engine": "aurora-postgresql", "deletion_protection": null})], [])
	count(check.deny) == 1 with input as inp
}

test_on if {
	inp := t.plan([t.change("aws_db_instance", "db", {"engine": "mysql", "deletion_protection": true})], [])
	count(check.deny) == 0 with input as inp
}

test_aurora_member_skipped if {
	inp := t.plan([t.change("aws_db_instance", "db", {"engine": "aurora-postgresql", "deletion_protection": false})], [])
	count(check.deny) == 0 with input as inp
}
