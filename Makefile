.PHONY: all fmt fmt-check opa-test go-test build check trivy

POLICIES := policies

all: fmt-check opa-test go-test check

fmt:
	opa fmt -w $(POLICIES)
	gofmt -w .

fmt-check:
	opa fmt --fail -l $(POLICIES)
	test -z "$$(gofmt -l .)"

opa-test:
	opa check --strict $(POLICIES)
	opa test $(POLICIES)

go-test:
	go vet ./...
	go test -race ./...

build:
	go build -o fixture-runner ./cmd/fixture-runner

# conftest on every fixture plan
check:
	go run ./cmd/fixture-runner -policies $(POLICIES)

# conftest and trivy
trivy:
	go run ./cmd/fixture-runner -policies $(POLICIES) -trivy
