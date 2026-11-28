package fixture

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mk(t *testing.T, root string, files ...string) {
	t.Helper()
	for _, f := range files {
		p := filepath.Join(root, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("{}"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDiscover(t *testing.T) {
	root := t.TempDir()
	mk(t, root,
		"s3-versioning/pass/plan.json", "s3-versioning/pass/main.tf",
		"s3-versioning/fail/plan.json",
		"eks-old-version/fail/plan.json",
		"README.md",
		"s3-versioning/notes/plan.json", // not pass or fail, ignored
	)
	cases, err := Discover(root)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, c := range cases {
		names = append(names, c.Name())
	}
	want := "eks-old-version/fail s3-versioning/fail s3-versioning/pass"
	if got := strings.Join(names, " "); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if cases[2].Plan != filepath.Join(root, "s3-versioning", "pass", "plan.json") || cases[2].Kind != Pass {
		t.Errorf("%+v", cases[2])
	}
}

func TestDiscoverMissingPlan(t *testing.T) {
	root := t.TempDir()
	mk(t, root, "kms-rotation/fail/main.tf")
	_, err := Discover(root)
	if err == nil || !strings.Contains(err.Error(), "render-plans.sh") {
		t.Errorf("want missing plan.json error, got %v", err)
	}
}

func TestDiscoverNoRoot(t *testing.T) {
	if _, err := Discover(filepath.Join(t.TempDir(), "nope")); err == nil {
		t.Error("want error")
	}
}
