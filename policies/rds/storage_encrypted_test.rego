package tfpp.rds.storage_encrypted_test

import rego.v1

import data.lib.tfpp.testing as t
import data.tfpp.rds.storage_encrypted as check

db(after) := t.plan([t.change("aws_db_instance", "db", object.union({"engine": "postgres"}, after))], [])

test_unencrypted if {
	t.ids(check.deny) == {"TFPP-RDS-001"} with input as db({"storage_encrypted": false})
}

test_default_null if {
	count(check.deny) == 1 with input as db({"storage_encrypted": null})
}

test_encrypted if {
	count(check.deny) == 0 with input as db({"storage_encrypted": true})
}

test_unencrypted_cluster if {
	count(check.deny) == 1 with input as t.plan([t.change("aws_rds_cluster", "c", {"engine": "aurora-postgresql", "storage_encrypted": false})], [])
}

# aurora instances take encryption from the cluster
test_aurora_instance_skipped if {
	inp := t.plan([t.change("aws_db_instance", "i", {"engine": "aurora-mysql", "storage_encrypted": false})], [])
	count(check.deny) == 0 with input as inp
}

test_unknown_skipped if {
	inp := t.plan([t.change_unknown("aws_db_instance", "db", {"engine": "postgres"}, ["storage_encrypted"])], [])
	count(check.deny) == 0 with input as inp
}
