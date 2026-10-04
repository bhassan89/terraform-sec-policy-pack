.PHONY: fmt fmt-check opa-test

POLICIES := policies

fmt:
	opa fmt -w $(POLICIES)

fmt-check:
	opa fmt --fail -l $(POLICIES)

opa-test:
	opa check --strict $(POLICIES)
	opa test $(POLICIES)
