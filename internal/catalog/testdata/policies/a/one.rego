# METADATA
# title: First check
# description: |
#   Multi-line description with id: NOT-THIS and a colon.
# scope: package
# custom:
#   id: TST-001
#   avd_id: TST-001
#   short_code: first-check
#   service: s3
#   severity: HIGH
#   input:
#     selector:
#       - type: json
package tst.a.one

import rego.v1

deny contains "x" if false
