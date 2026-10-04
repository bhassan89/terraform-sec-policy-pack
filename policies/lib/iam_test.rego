package lib.tfpp.iam_test

import rego.v1

import data.lib.tfpp.iam

test_wildcard_principal_forms if {
	iam.wildcard_principal({"Principal": "*"})
	iam.wildcard_principal({"Principal": {"AWS": "*"}})
	iam.wildcard_principal({"Principal": {"AWS": ["arn:aws:iam::111122223333:root", "*"]}})
	not iam.wildcard_principal({"Principal": {"AWS": "arn:aws:iam::111122223333:root"}})
	not iam.wildcard_principal({"Principal": {"Service": "logs.amazonaws.com"}})
}

test_public_allow_needs_allow_and_no_condition if {
	iam.public_allow({"Effect": "Allow", "Principal": "*"})
	not iam.public_allow({"Effect": "Deny", "Principal": "*"})
	not iam.public_allow({"Effect": "Allow", "Principal": "*", "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-1"}}})
}

test_statements_object_or_list if {
	count(iam.statements({"Statement": {"Effect": "Allow"}})) == 1
	count(iam.statements({"Statement": [{"Effect": "Allow"}, {"Effect": "Deny"}]})) == 2
}

test_doc_ignores_non_json if {
	not iam.doc("not json")
	not iam.doc(null)
	iam.doc(`{"Version":"2012-10-17"}`).Version == "2012-10-17"
}
