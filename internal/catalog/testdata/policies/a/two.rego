# METADATA
# title: "Second check"
# scope: package
# custom:
#   id: "TST-002"
#   short_code: 'second-check'
#   severity: LOW
package tst.a.two

import rego.v1

deny contains "x" if false
