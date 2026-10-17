package tfpp.rds.publicly_accessible_test

import rego.v1

import data.lib.tfpp.testing as t
import data.tfpp.rds.publicly_accessible as check

test_public_instance if {
	inp := t.plan([t.change("aws_db_instance", "db", {"publicly_accessible": true})], [])
	t.ids(check.deny) == {"TFPP-RDS-002"} with input as inp
}

test_public_cluster_instance if {
	inp := t.plan([t.change("aws_rds_cluster_instance", "i", {"publicly_accessible": true})], [])
	count(check.deny) == 1 with input as inp
}

test_private if {
	inp := t.plan(
		[
			t.change("aws_db_instance", "db", {"publicly_accessible": false}),
			t.change("aws_rds_cluster_instance", "i", {"publicly_accessible": false}),
		],
		[],
	)
	count(check.deny) == 0 with input as inp
}
