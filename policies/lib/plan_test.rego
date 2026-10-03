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

test_config_resources_in_modules if {
	inp := {"configuration": {"root_module": {
		"resources": [{"address": "aws_s3_bucket.root", "mode": "managed"}],
		"module_calls": {"logs": {"module": {
			"resources": [{"address": "aws_s3_bucket.inner", "mode": "managed"}],
			"module_calls": {"deep": {"module": {"resources": [{"address": "aws_kms_key.k", "mode": "managed"}]}}},
		}}},
	}}}
	addrs := {a | some a, _ in plan.config_resources} with input as inp
	addrs == {"aws_s3_bucket.root", "module.logs.aws_s3_bucket.inner", "module.logs.module.deep.aws_kms_key.k"}
}

# encryption_config.resources is an attribute named "resources" inside
# expressions; it must not be mistaken for a resource list
test_config_resources_ignores_nested_resources_attr if {
	inp := {"configuration": {"root_module": {"resources": [{
		"address": "aws_eks_cluster.c",
		"mode": "managed",
		"expressions": {"encryption_config": [{"resources": {"constant_value": ["secrets"]}}]},
	}]}}}
	addrs := {a | some a, _ in plan.config_resources} with input as inp
	addrs == {"aws_eks_cluster.c"}
}

test_links_by_reference if {
	b := t.change("aws_s3_bucket", "b", {})
	v := t.change_unknown("aws_s3_bucket_versioning", "v", {}, ["bucket"])
	inp := t.plan([b, v], [t.config("aws_s3_bucket_versioning", "v", {"bucket": ["aws_s3_bucket.b.id", "aws_s3_bucket.b"]})])
	plan.links(v, "bucket", b) with input as inp
}

test_links_by_reference_with_count if {
	b := object.union(t.change("aws_s3_bucket", "b", {}), {"address": "aws_s3_bucket.b[0]", "index": 0})
	v := t.change_unknown("aws_s3_bucket_versioning", "v", {}, ["bucket"])
	inp := t.plan([b, v], [t.config("aws_s3_bucket_versioning", "v", {"bucket": ["aws_s3_bucket.b[0].id", "aws_s3_bucket.b[0]", "aws_s3_bucket.b"]})])
	plan.links(v, "bucket", b) with input as inp
}

test_links_by_literal_name if {
	b := t.change("aws_s3_bucket", "b", {"bucket": "logs-123"})
	v := t.change("aws_s3_bucket_versioning", "v", {"bucket": "logs-123"})
	plan.links(v, "bucket", b) with input as t.plan([b, v], [])
}

test_no_link_to_other_bucket if {
	b := t.change("aws_s3_bucket", "b", {"bucket": "logs-123"})
	other := t.change("aws_s3_bucket", "other", {"bucket": "other-123"})
	v := t.change_unknown("aws_s3_bucket_versioning", "v", {}, ["bucket"])
	inp := t.plan([b, other, v], [t.config("aws_s3_bucket_versioning", "v", {"bucket": ["aws_s3_bucket.other.id", "aws_s3_bucket.other"]})])
	not plan.links(v, "bucket", b) with input as inp
}

# same local address in two modules is two different buckets
test_no_link_across_modules if {
	b := object.union(t.change("aws_s3_bucket", "b", {}), {"address": "module.x.aws_s3_bucket.b", "module_address": "module.x"})
	v := t.change_unknown("aws_s3_bucket_versioning", "v", {}, ["bucket"])
	inp := t.plan([b, v], [t.config("aws_s3_bucket_versioning", "v", {"bucket": ["aws_s3_bucket.b.id", "aws_s3_bucket.b"]})])
	not plan.links(v, "bucket", b) with input as inp
}

test_result_takes_id_from_metadata if {
	chain := [{"path": ["data", "x", "deny"]}, {"path": ["data", "x"], "annotations": {"custom": {"id": "TFPP-X-001"}}}]
	plan.result(chain, "bad", {"address": "aws_s3_bucket.b"}) == {
		"msg": "aws_s3_bucket.b: bad",
		"id": "TFPP-X-001",
		"address": "aws_s3_bucket.b",
	}
}
