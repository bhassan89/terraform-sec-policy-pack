# Builders for unit tests: minimal plan documents with only the fields the
# checks read.
package lib.tfpp.testing

import rego.v1

# change(type, name, after) is a create of one root-module resource.
change(t, name, after) := {
	"address": sprintf("%s.%s", [t, name]),
	"mode": "managed",
	"type": t,
	"name": name,
	"change": {"actions": ["create"], "after": after, "after_unknown": {}},
}

# Same, with some attributes unknown until apply.
change_unknown(t, name, after, unknown) := object.union(
	change(t, name, after),
	{"change": {"actions": ["create"], "after": after, "after_unknown": {k: true | some k in unknown}}},
)

# plan(changes, config) wraps resource changes and configuration resources.
plan(changes, config) := {
	"resource_changes": changes,
	"configuration": {"root_module": {"resources": config}},
}

# config(type, name, refs) is a configuration resource whose attributes
# reference other resources, e.g. {"bucket": ["aws_s3_bucket.b.id", "aws_s3_bucket.b"]}.
config(t, name, refs) := {
	"address": sprintf("%s.%s", [t, name]),
	"mode": "managed",
	"type": t,
	"name": name,
	"expressions": {attr: {"references": r} | some attr, r in refs},
}

ids(results) := {r.id | some r in results}
