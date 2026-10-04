# Helpers for IAM-style policy documents embedded in plan values as JSON
# strings (bucket policies, KMS key policies).
package lib.tfpp.iam

import rego.v1

# Parsed document, undefined if the string is unknown or not JSON.
doc(s) := json.unmarshal(s) if {
	is_string(s)
	json.is_valid(s)
}

statements(d) := d.Statement if is_array(d.Statement)

statements(d) := [d.Statement] if is_object(d.Statement)

as_array(x) := x if is_array(x)

as_array(x) := [x] if not is_array(x)

# "Principal": "*" or {"AWS": "*"} or {"AWS": ["*", ...]}
wildcard_principal(s) if s.Principal == "*"

wildcard_principal(s) if {
	is_object(s.Principal)
	"*" in as_array(s.Principal.AWS)
}

# Allow to everyone with nothing narrowing it down. A Condition on
# aws:SourceVpce, aws:PrincipalOrgID etc. makes Principal * a normal pattern, so
# any condition at all counts as scoped. That misses conditions that don't
# restrict anything, which is a documented limitation.
public_allow(s) if {
	s.Effect == "Allow"
	wildcard_principal(s)
	not s.Condition
}

sid(s, _) := s.Sid

sid(s, i) := sprintf("#%d", [i]) if not s.Sid
