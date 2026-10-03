package lib.tfpp.plan_test

import rego.v1

import data.lib.tfpp.plan
import data.lib.tfpp.testing as t

test_resources_skips_deletes_and_data if {
	inp := t.plan(
		[
			t.change("aws_s3_bucket", "keep", {}),
			object.union(t.change("aws_s3_bucket", "gone", {}), {"change": {"actions": ["delete"]}}),
			object.union(t.change("aws_s3_bucket", "lookup", {}), {"mode": "data"}),
		],
		[],
	)
	{r.name | some r in plan.resources("aws_s3_bucket")} == {"keep"} with input as inp
}

test_replace_counts if {
	inp := t.plan([object.union(t.change("aws_s3_bucket", "b", {}), {"change": {"actions": ["delete", "create"]}})], [])
	count(plan.resources("aws_s3_bucket")) == 1 with input as inp
}

test_strip_index if {
	plan.strip_index(`module.a["x"].module.b[0].aws_s3_bucket.c["k.y"]`) == "module.a.module.b.aws_s3_bucket.c"
}

test_result_takes_id_from_metadata if {
	chain := [{"path": ["data", "x", "deny"]}, {"path": ["data", "x"], "annotations": {"custom": {"id": "TFPP-X-001"}}}]
	plan.result(chain, "bad", {"address": "aws_s3_bucket.b"}) == {
		"msg": "aws_s3_bucket.b: bad",
		"id": "TFPP-X-001",
		"address": "aws_s3_bucket.b",
	}
}
