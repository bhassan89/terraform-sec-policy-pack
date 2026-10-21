package tfpp.rds.iam_auth_test

import rego.v1

import data.lib.tfpp.testing as t
import data.tfpp.rds.iam_auth as check

db(engine, on) := t.plan([t.change("aws_db_instance", "db", {"engine": engine, "iam_database_authentication_enabled": on})], [])

test_off if {
	t.ids(check.deny) == {"TFPP-RDS-005"} with input as db("postgres", false)
}

test_on if {
	count(check.deny) == 0 with input as db("mysql", true)
}

test_unsupported_engine_skipped if {
	count(check.deny) == 0 with input as db("sqlserver-se", false)
}

test_aurora_cluster if {
	inp := t.plan([t.change("aws_rds_cluster", "c", {"engine": "aurora-mysql", "iam_database_authentication_enabled": false})], [])
	count(check.deny) == 1 with input as inp
}
