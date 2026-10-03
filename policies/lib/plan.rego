# Helpers for reading `terraform show -json` plan output.
#
# Checks look at resource_changes (the planned "after" values) and at the
# configuration block, which is the only place that records which resource
# another resource points at before apply. A new bucket's id is unknown at plan
# time, so aws_s3_bucket_versioning.bucket = aws_s3_bucket.x.id can only be
# linked back to the bucket through configuration references.
package lib.tfpp.plan

import rego.v1

# Managed resources of type t that still exist after apply.
resources(t) := {r |
	some r in input.resource_changes
	r.type == t
	r.mode == "managed"
	not deleted(r)
}

deleted(r) if r.change.actions == ["delete"]

after(r) := object.get(r.change, "after", {})

# true when terraform can't know the value until apply
unknown(r, attr) if r.change.after_unknown[attr] == true

# Value is set to something other than null and isn't unknown.
known(r, attr) if {
	not unknown(r, attr)
	after(r)[attr] != null
}

is_true(r, attr) if after(r)[attr] == true

# First element of a nested block (vpc_config, environment, ...), {} if absent.
block(r, name) := b if {
	some b in after(r)[name]
} else := {}

# Address without count/for_each keys, e.g. module.a["x"].aws_s3_bucket.b[0]
# becomes module.a.aws_s3_bucket.b. That is how configuration names resources.
strip_index(addr) := regex.replace(addr, `\[[^\]]*\]`, "")

module_prefix(r) := sprintf("%s.", [strip_index(r.module_address)]) if r.module_address

module_prefix(r) := "" if not r.module_address

# Address relative to the module the resource lives in, which is what
# configuration references use.
local_address(r) := sprintf("%s.%s", [r.type, r.name])

config_address(r) := concat("", [module_prefix(r), local_address(r)])

# Configuration resources keyed by module-qualified address.
config_resources[addr] := res if {
	walk(input.configuration.root_module, [path, res])
	count(path) >= 2
	path[count(path) - 2] == "resources"
	is_number(path[count(path) - 1])
	res.address
	res.mode == "managed"
	addr := concat("", [module_path(path), res.address])
}

module_path(path) := concat("", [sprintf("module.%s.", [path[i + 1]]) |
	some i, p in path
	p == "module_calls"
])

# Does resource r point at target through attribute attr? Either a reference in
# configuration (aws_s3_bucket.x.id) or a literal value that matches one of the
# target's known identifiers.
links(r, attr, target) if {
	module_prefix(r) == module_prefix(target)
	cfg := config_resources[config_address(r)]
	some ref in cfg.expressions[attr].references
	ref_matches(ref, local_address(target))
}

links(r, attr, target) if {
	v := after(r)[attr]
	is_string(v)
	v != ""
	some k in ["bucket", "id", "arn", "name", "key_id", "function_name"]
	after(target)[k] == v
}

ref_matches(ref, addr) if ref == addr

ref_matches(ref, addr) if startswith(ref, sprintf("%s.", [addr]))

ref_matches(ref, addr) if startswith(ref, sprintf("%s[", [addr]))

# Resources of type t whose attribute attr points at target.
linked(t, attr, target) := {r |
	some r in resources(t)
	links(r, attr, target)
}

# Build a deny result. The check id comes from the calling package's METADATA so
# it is written down once. conftest keeps the extra keys as metadata, trivy
# drops them and shows custom.id instead.
result(chain, msg, r) := {
	"msg": sprintf("%s: %s", [r.address, msg]),
	"id": check_id(chain),
	"address": r.address,
}

check_id(chain) := id if {
	some e in chain
	id := e.annotations.custom.id
}
