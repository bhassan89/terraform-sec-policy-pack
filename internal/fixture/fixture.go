// Package fixture finds the fixtures/<short_code>/{pass,fail} directories.
package fixture

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

// Kind says what a fixture should produce.
type Kind string

const (
	// Pass fixtures must produce no findings from any check.
	Pass Kind = "pass"
	// Fail fixtures must produce findings from their own check and no other.
	Fail Kind = "fail"
)

// Case is one fixture directory.
type Case struct {
	Check string // directory name, matches a check's short_code
	Kind  Kind
	Dir   string
	Plan  string // path to plan.json
}

// Name is the label used in output, e.g. s3-versioning/fail.
func (c Case) Name() string { return c.Check + "/" + string(c.Kind) }

// Discover lists fixture cases under root, sorted by check then kind. A
// pass or fail directory without a plan.json is an error: it means someone
// added main.tf and forgot to run scripts/render-plans.sh.
func Discover(root string) ([]Case, error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	var cases []Case
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		for _, k := range []Kind{Fail, Pass} {
			dir := filepath.Join(root, e.Name(), string(k))
			if _, err := os.Stat(dir); os.IsNotExist(err) {
				continue
			} else if err != nil {
				return nil, err
			}
			plan := filepath.Join(dir, "plan.json")
			if _, err := os.Stat(plan); err != nil {
				return nil, fmt.Errorf("%s: no plan.json, run scripts/render-plans.sh %s", dir, dir)
			}
			cases = append(cases, Case{Check: e.Name(), Kind: k, Dir: dir, Plan: plan})
		}
	}
	sort.SliceStable(cases, func(i, j int) bool {
		if cases[i].Check != cases[j].Check {
			return cases[i].Check < cases[j].Check
		}
		return cases[i].Kind < cases[j].Kind
	})
	return cases, nil
}
