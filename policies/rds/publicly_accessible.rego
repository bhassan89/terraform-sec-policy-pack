# METADATA
# title: RDS instance is publicly accessible
# description: |
#   publicly_accessible = true gives the instance a public DNS name that
#   resolves to a public IP. Whether it is reachable then depends only on the
#   security group and subnet route table, one mistake away from the internet.
# scope: package
# related_resources:
#   - https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_VPC.WorkingWithRDSInstanceinaVPC.html
# custom:
#   id: TFPP-RDS-002
#   avd_id: TFPP-RDS-002
#   short_code: rds-public
#   provider: aws
#   service: rds
#   severity: CRITICAL
#   recommended_action: Set publicly_accessible = false and reach the database through a private subnet, VPN or bastion.
#   input:
#     selector:
#       - type: json
package tfpp.rds.publicly_accessible

import rego.v1

import data.lib.tfpp.plan

instance_types := ["aws_db_instance", "aws_rds_cluster_instance"]

deny contains res if {
	some t in instance_types
	some r in plan.resources(t)
	plan.is_true(r, "publicly_accessible")
	res := plan.result(rego.metadata.chain(), "publicly_accessible = true", r)
}
