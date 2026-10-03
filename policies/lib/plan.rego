# Helpers for reading `terraform show -json` plan output.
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
