package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func read(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseConftest(t *testing.T) {
	tests := []struct {
		file string
		want []Finding
	}{
		{"conftest-fail.json", []Finding{{ID: "TFPP-S3-003", Message: "aws_s3_bucket.data: versioning is not enabled", Address: "aws_s3_bucket.data"}}},
		{"conftest-pass.json", nil},
		// a plain string deny from someone else's policy has no id
		{"conftest-string-deny.json", []Finding{{Message: "bucket has no tags"}}},
	}
	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			got, err := ParseConftest(read(t, tt.file))
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got %+v\nwant %+v", got, tt.want)
			}
		})
	}
}

func TestParseConftestErrors(t *testing.T) {
	for _, in := range []string{"", "  \n", "Error: running test: load: loading policies", "{\"not\": \"an array\"}"} {
		if _, err := ParseConftest([]byte(in)); err == nil {
			t.Errorf("ParseConftest(%q): want error", in)
		}
	}
}

func TestParseTrivy(t *testing.T) {
	got, err := ParseTrivy(read(t, "trivy-fail.json"))
	if err != nil {
		t.Fatal(err)
	}
	want := []Finding{{ID: "TFPP-KMS-001", Message: "aws_kms_key.app: enable_key_rotation is not true", Address: "aws_kms_key.app"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}

	got, err = ParseTrivy(read(t, "trivy-pass.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("pass report: got %+v", got)
	}

	if _, err := ParseTrivy([]byte("2026-10-01T10:00:00Z FATAL no such file")); err == nil {
		t.Error("want error on non-JSON output")
	}
}

func TestAddressFromMessage(t *testing.T) {
	tests := map[string]string{
		"aws_s3_bucket.data: versioning is not enabled":       "aws_s3_bucket.data",
		`module.a["x"].aws_kms_key.k[0]: rotation off`:        `module.a["x"].aws_kms_key.k[0]`,
		"Cluster does not have secret encryption enabled.":    "",
		"some message: with a colon but spaces before it ...": "",
	}
	for msg, want := range tests {
		if got := addressFromMessage(msg); got != want {
			t.Errorf("addressFromMessage(%q) = %q, want %q", msg, got, want)
		}
	}
}

type call struct {
	name string
	args []string
}

func fakeExec(stdout, stderr string, err error, calls *[]call) ExecFunc {
	return func(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
		*calls = append(*calls, call{name, args})
		return []byte(stdout), []byte(stderr), err
	}
}

var errExit1 = errors.New("exit status 1")

func TestConftestRun(t *testing.T) {
	var calls []call
	c := Conftest{Bin: "/opt/conftest", Policies: "policies", Exec: fakeExec(string(read(t, "conftest-fail.json")), "", errExit1, &calls)}
	got, err := c.Run(context.Background(), "fixtures/s3-versioning/fail/plan.json")
	if err != nil {
		t.Fatalf("exit 1 with valid JSON should not be an error: %v", err)
	}
	if len(got) != 1 || got[0].ID != "TFPP-S3-003" {
		t.Errorf("got %+v", got)
	}
	if calls[0].name != "/opt/conftest" {
		t.Errorf("binary %q", calls[0].name)
	}
	args := strings.Join(calls[0].args, " ")
	for _, want := range []string{"--all-namespaces", "-o json", "-p policies", "fixtures/s3-versioning/fail/plan.json"} {
		if !strings.Contains(args, want) {
			t.Errorf("args %q missing %q", args, want)
		}
	}
}

func TestConftestRunBrokenPolicy(t *testing.T) {
	var calls []call
	c := Conftest{Policies: "policies", Exec: fakeExec("", "rego_parse_error: unexpected eof token", errExit1, &calls)}
	_, err := c.Run(context.Background(), "plan.json")
	if err == nil || !strings.Contains(err.Error(), "rego_parse_error") {
		t.Fatalf("want error carrying stderr, got %v", err)
	}
	if calls[0].name != "conftest" {
		t.Errorf("default binary: %q", calls[0].name)
	}
}

func TestTrivyRun(t *testing.T) {
	var calls []call
	tr := Trivy{Policies: "policies", Exec: fakeExec(string(read(t, "trivy-fail.json")), "", nil, &calls)}
	got, err := tr.Run(context.Background(), "plan.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].ID != "TFPP-KMS-001" {
		t.Errorf("got %+v", got)
	}
	args := strings.Join(calls[0].args, " ")
	for _, want := range []string{"--misconfig-scanners json", "--config-check policies", "--check-namespaces tfpp", "--format json"} {
		if !strings.Contains(args, want) {
			t.Errorf("args %q missing %q", args, want)
		}
	}

	tr.Exec = fakeExec("", "FATAL config scan error", errExit1, &calls)
	if _, err := tr.Run(context.Background(), "plan.json"); err == nil || !strings.Contains(err.Error(), "FATAL") {
		t.Errorf("want error with stderr, got %v", err)
	}
}
