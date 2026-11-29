package harness

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/bhassan89/terraform-sec-policy-pack/internal/catalog"
	"github.com/bhassan89/terraform-sec-policy-pack/internal/engine"
	"github.com/bhassan89/terraform-sec-policy-pack/internal/fixture"
)

func f(id string) engine.Finding { return engine.Finding{ID: id, Message: "m"} }

func TestEvaluate(t *testing.T) {
	tests := []struct {
		name     string
		expected []string
		findings []engine.Finding
		ok       bool
		reason   string
	}{
		{"fail fixture, own id", []string{"A-1"}, []engine.Finding{f("A-1")}, true, ""},
		{"fail fixture, own id twice", []string{"A-1"}, []engine.Finding{f("A-1"), f("A-1")}, true, ""},
		{"fail fixture, nothing", []string{"A-1"}, nil, false, "missing A-1"},
		{"fail fixture, other id too", []string{"A-1"}, []engine.Finding{f("A-1"), f("B-2")}, false, "unexpected B-2"},
		{"fail fixture, only other id", []string{"A-1"}, []engine.Finding{f("B-2")}, false, "missing A-1; unexpected B-2"},
		{"pass fixture, clean", []string{}, nil, true, ""},
		{"pass fixture, finding", []string{}, []engine.Finding{f("C-3")}, false, "unexpected C-3"},
		{"finding without id", []string{}, []engine.Finding{f("")}, false, "unexpected (no id)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := Evaluate("x/fail", "conftest", tt.expected, tt.findings)
			if o.OK != tt.ok || o.Reason != tt.reason {
				t.Errorf("ok=%v reason=%q, want ok=%v reason=%q", o.OK, o.Reason, tt.ok, tt.reason)
			}
		})
	}
}

func TestEvaluateGotSortedUnique(t *testing.T) {
	o := Evaluate("x", "e", nil, []engine.Finding{f("B"), f("A"), f("B")})
	if !reflect.DeepEqual(o.Got, []string{"A", "B"}) {
		t.Errorf("got %v", o.Got)
	}
}

var checks = []catalog.Check{
	{ID: "TFPP-S3-003", ShortCode: "s3-versioning"},
	{ID: "TFPP-KMS-001", ShortCode: "kms-rotation"},
}

func cs(names ...string) []fixture.Case {
	var out []fixture.Case
	for _, n := range names {
		check, kind, _ := strings.Cut(n, "/")
		out = append(out, fixture.Case{Check: check, Kind: fixture.Kind(kind), Plan: n})
	}
	return out
}

func TestCoverage(t *testing.T) {
	gaps := Coverage(checks, cs("s3-versioning/fail", "s3-versioning/pass", "kms-rotation/fail"))
	if len(gaps) != 1 || !strings.Contains(gaps[0], "TFPP-KMS-001: no pass fixture") {
		t.Errorf("gaps %v", gaps)
	}
}

func TestExpectedUnknownFixture(t *testing.T) {
	_, err := Expected(cs("typo-check/fail")[0], catalog.ByShortCode(checks))
	if err == nil {
		t.Error("want error for fixture with no matching check")
	}
}

// fakeEngine answers from a map of plan path to findings.
type fakeEngine struct {
	name    string
	results map[string][]engine.Finding
	err     error
}

func (e fakeEngine) Name() string { return e.name }
func (e fakeEngine) Run(_ context.Context, plan string) ([]engine.Finding, error) {
	if e.err != nil {
		return nil, e.err
	}
	return e.results[plan], nil
}

func TestRun(t *testing.T) {
	cases := cs("kms-rotation/fail", "kms-rotation/pass", "s3-versioning/fail", "s3-versioning/pass")
	good := fakeEngine{name: "conftest", results: map[string][]engine.Finding{
		"kms-rotation/fail":  {f("TFPP-KMS-001")},
		"s3-versioning/fail": {f("TFPP-S3-003")},
	}}
	// second engine gets the s3 pass fixture wrong
	leaky := fakeEngine{name: "trivy", results: map[string][]engine.Finding{
		"kms-rotation/fail":  {f("TFPP-KMS-001")},
		"s3-versioning/fail": {f("TFPP-S3-003")},
		"s3-versioning/pass": {f("TFPP-S3-003")},
	}}
	out, err := Run(context.Background(), cases, checks, []engine.Engine{good, leaky}, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 8 {
		t.Fatalf("%d outcomes", len(out))
	}
	var bad []string
	for i, o := range out {
		wantEngine := []string{"conftest", "trivy"}[i%2]
		if o.Engine != wantEngine || o.Fixture != cases[i/2].Name() {
			t.Errorf("outcome %d out of order: %s %s", i, o.Engine, o.Fixture)
		}
		if !o.OK {
			bad = append(bad, o.Engine+" "+o.Fixture)
		}
	}
	if !reflect.DeepEqual(bad, []string{"trivy s3-versioning/pass"}) {
		t.Errorf("failures %v", bad)
	}
}

func TestRunEngineError(t *testing.T) {
	broken := fakeEngine{name: "conftest", err: errors.New("conftest: rego_parse_error")}
	out, err := Run(context.Background(), cs("kms-rotation/pass"), checks, []engine.Engine{broken}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if out[0].OK || !strings.Contains(out[0].Reason, "rego_parse_error") {
		t.Errorf("%+v", out[0])
	}
}
