package catalog

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoad(t *testing.T) {
	checks, err := Load("testdata/policies")
	if err != nil {
		t.Fatal(err)
	}
	if len(checks) != 2 {
		t.Fatalf("got %d checks: %+v", len(checks), checks)
	}
	one := checks[0]
	if one.ID != "TST-001" || one.AVDID != "TST-001" || one.ShortCode != "first-check" ||
		one.Severity != "HIGH" || one.Service != "s3" || one.Title != "First check" || one.Package != "tst.a.one" {
		t.Errorf("first: %+v", one)
	}
	two := checks[1]
	if two.ID != "TST-002" || two.ShortCode != "second-check" || two.Title != "Second check" {
		t.Errorf("quotes not stripped: %+v", two)
	}
	if two.File != filepath.Join("testdata", "policies", "a", "two.rego") {
		t.Errorf("file: %q", two.File)
	}
}

func TestParseIgnoresDescriptionKeys(t *testing.T) {
	c, err := Parse(strings.NewReader(`# METADATA
# description: |
#   id: nope
# custom:
#   id: REAL-1
#   short_code: real
package p
`))
	if err != nil {
		t.Fatal(err)
	}
	if c.ID != "REAL-1" {
		t.Errorf("id %q", c.ID)
	}
}

func TestParseRuleMetadataAfterPackage(t *testing.T) {
	// only the block before the package line counts
	c, err := Parse(strings.NewReader("package p\n\n# METADATA\n# custom:\n#   id: X\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.ID != "" || c.Package != "p" {
		t.Errorf("%+v", c)
	}
}

func TestLoadDuplicates(t *testing.T) {
	dir := t.TempDir()
	write := func(name, code string) {
		body := fmt.Sprintf("# METADATA\n# custom:\n#   id: DUP-1\n#   short_code: %s\npackage p.%s\n", code, code)
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("a.rego", "a-code")
	write("b.rego", "b-code")
	if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), "duplicate id DUP-1") {
		t.Errorf("want duplicate id error, got %v", err)
	}
}

func TestLoadMissingShortCode(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "x.rego"), []byte("# METADATA\n# custom:\n#   id: X-1\npackage x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), "short_code") {
		t.Errorf("want short_code error, got %v", err)
	}
}

// The real policy pack: every check has an id, a short_code, and a severity
// Trivy understands.
func TestLoadPolicyPack(t *testing.T) {
	checks, err := Load("../../policies")
	if err != nil {
		t.Fatal(err)
	}
	if len(checks) < 20 {
		t.Errorf("only %d checks", len(checks))
	}
	sev := map[string]bool{"LOW": true, "MEDIUM": true, "HIGH": true, "CRITICAL": true}
	for _, c := range checks {
		if !strings.HasPrefix(c.ID, "TFPP-") || c.AVDID != c.ID {
			t.Errorf("%s: id %q avd_id %q", c.File, c.ID, c.AVDID)
		}
		if !sev[c.Severity] {
			t.Errorf("%s: severity %q", c.ID, c.Severity)
		}
		if c.Title == "" || !strings.HasPrefix(c.Package, "tfpp.") {
			t.Errorf("%s: title %q package %q", c.ID, c.Title, c.Package)
		}
	}
}
