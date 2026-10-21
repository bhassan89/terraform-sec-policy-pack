# RDS helpers shared by the rds checks.
package lib.tfpp.rds

import rego.v1

import data.lib.tfpp.plan

# Aurora instances inherit storage encryption, deletion protection, backups
# and IAM auth from their cluster, so instance-level checks skip them.
aurora(r) if startswith(object.get(plan.after(r), "engine", ""), "aurora")

# Standalone DB instances plus Aurora/Multi-AZ clusters: the resources that
# own storage and backup settings.
storage_owners contains r if {
	some r in plan.resources("aws_db_instance")
	not aurora(r)
}

storage_owners contains r if {
	some r in plan.resources("aws_rds_cluster")
}
