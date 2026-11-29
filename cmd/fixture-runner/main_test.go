package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const policy = `# METADATA
# title: versioning
# custom:
#   id: TFPP-S3-003
#   short_code: s3-versioning
#   severity: MEDIUM
package tfpp.s3.versioning
`

// layout writes a one-check policy dir and fixtures for it, returning both paths.
func layout(t *testing.T, kinds ...string) (policies, fixtures string) {
	t.Helper()
	root := t.TempDir()
	policies = filepath.Join(root, "policies")
	fixtures = filepath.Join(root, "fixtures")
	if err := os.MkdirAll(policies, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(policies, "versioning.rego"), []byte(policy), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, k := range kinds {
		dir := filepath.Join(fixtures, "s3-versioning", k)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "plan.json"), []byte("{}"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return policies, fixtures
}

func conftestJSON(ids ...string) string {
	var fails []string
	for _, id := range ids {
		fails = append(fails, fmt.Sprintf(`{"msg": "aws_s3_bucket.b: x", "metadata": {"id": %q}}`, id))
	}
	return fmt.Sprintf(`[{"filename": "plan.json", "namespace": "tfpp.s3.versioning", "failures": [%s]}]`, strings.Join(fails, ","))
}

// fakeConftest answers per fixture kind, keyed on the plan path argument.
func fakeConftest(answers map[string]string) func(context.Context, string, ...string) ([]byte, []byte, error) {
	return func(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
		plan := args[len(args)-1]
		for kind, out := range answers {
			if strings.Contains(plan, string(filepath.Separator)+kind+string(filepath.Separator)) {
				return []byte(out), nil, nil
			}
		}
		return nil, []byte("unexpected plan " + plan), fmt.Errorf("exit status 2")
	}
}

func TestRunAllGood(t *testing.T) {
	policies, fixtures := layout(t, "pass", "fail")
	var out, errb bytes.Buffer
	exec := fakeConftest(map[string]string{"fail": conftestJSON("TFPP-S3-003", "TFPP-S3-003"), "pass": conftestJSON()})
	code := run(context.Background(), []string{"-policies", policies, "-fixtures", fixtures}, &out, &errb, exec)
	if code != 0 {
		t.Fatalf("exit %d\n%s%s", code, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "1 checks, 2 fixtures, 1 engine(s): 2 ok, 0 failed") {
		t.Errorf("summary:\n%s", out.String())
	}
}

func TestRunPassFixtureWithFinding(t *testing.T) {
	policies, fixtures := layout(t, "pass", "fail")
	var out, errb bytes.Buffer
	exec := fakeConftest(map[string]string{"fail": conftestJSON("TFPP-S3-003"), "pass": conftestJSON("TFPP-S3-003")})
	code := run(context.Background(), []string{"-policies", policies, "-fixtures", fixtures}, &out, &errb, exec)
	if code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	if !strings.Contains(out.String(), "FAIL  conftest  s3-versioning/pass") || !strings.Contains(out.String(), "unexpected TFPP-S3-003") {
		t.Errorf("output:\n%s", out.String())
	}
}

func TestRunFailFixtureTripsOtherCheck(t *testing.T) {
	policies, fixtures := layout(t, "pass", "fail")
	var out, errb bytes.Buffer
	exec := fakeConftest(map[string]string{"fail": conftestJSON("TFPP-S3-003", "TFPP-S3-001"), "pass": conftestJSON()})
	if code := run(context.Background(), []string{"-policies", policies, "-fixtures", fixtures, "-o", "json"}, &out, &errb, exec); code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	var rep struct {
		Failed   int `json:"failed"`
		Outcomes []struct {
			Fixture string   `json:"fixture"`
			OK      bool     `json:"ok"`
			Got     []string `json:"got"`
		} `json:"outcomes"`
	}
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Failed != 1 || rep.Outcomes[0].Fixture != "s3-versioning/fail" || rep.Outcomes[0].OK ||
		strings.Join(rep.Outcomes[0].Got, ",") != "TFPP-S3-001,TFPP-S3-003" {
		t.Errorf("%+v", rep)
	}
}

func TestRunCoverageGap(t *testing.T) {
	policies, fixtures := layout(t, "fail")
	var out, errb bytes.Buffer
	exec := fakeConftest(map[string]string{"fail": conftestJSON("TFPP-S3-003")})
	if code := run(context.Background(), []string{"-policies", policies, "-fixtures", fixtures}, &out, &errb, exec); code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	if !strings.Contains(out.String(), "FAIL coverage: TFPP-S3-003: no pass fixture") {
		t.Errorf("output:\n%s", out.String())
	}
}

// -run narrows the fixtures and skips the coverage check
func TestRunFilter(t *testing.T) {
	policies, fixtures := layout(t, "fail")
	var out, errb bytes.Buffer
	exec := fakeConftest(map[string]string{"fail": conftestJSON("TFPP-S3-003")})
	if code := run(context.Background(), []string{"-policies", policies, "-fixtures", fixtures, "-run", "versioning/fail"}, &out, &errb, exec); code != 0 {
		t.Fatalf("exit %d\n%s", code, out.String())
	}
	if code := run(context.Background(), []string{"-policies", policies, "-fixtures", fixtures, "-run", "nomatch"}, &out, &errb, exec); code != 2 {
		t.Fatalf("no match: exit %d, want 2", code)
	}
}

func TestRunEngineError(t *testing.T) {
	policies, fixtures := layout(t, "pass", "fail")
	var out, errb bytes.Buffer
	exec := fakeConftest(map[string]string{}) // every call fails
	if code := run(context.Background(), []string{"-policies", policies, "-fixtures", fixtures}, &out, &errb, exec); code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	if !strings.Contains(out.String(), "unexpected plan") {
		t.Errorf("engine stderr not shown:\n%s", out.String())
	}
}

func TestRunBadFlags(t *testing.T) {
	var out, errb bytes.Buffer
	for _, args := range [][]string{{"-o", "yaml"}, {"-nope"}, {"-policies", filepath.Join(t.TempDir(), "missing")}} {
		if code := run(context.Background(), args, &out, &errb, nil); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
}

// The real policy pack and fixtures line up: every check has both fixtures and
// every fixture directory names a check. Runs without conftest installed.
func TestRepoLayout(t *testing.T) {
	var out, errb bytes.Buffer
	exec := func(_ context.Context, _ string, _ ...string) ([]byte, []byte, error) {
		return []byte(conftestJSON()), nil, nil
	}
	run(context.Background(), []string{"-policies", "../../policies", "-fixtures", "../../fixtures", "-o", "json"}, &out, &errb, exec)
	if errb.Len() > 0 {
		t.Fatalf("stderr: %s", errb.String())
	}
	var rep struct {
		Checks int      `json:"checks"`
		Gaps   []string `json:"coverage_gaps"`
	}
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Checks < 20 || len(rep.Gaps) != 0 {
		t.Errorf("checks=%d gaps=%v", rep.Checks, rep.Gaps)
	}
}
