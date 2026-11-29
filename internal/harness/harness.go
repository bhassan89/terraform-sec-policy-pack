// Package harness checks fixture results against what each fixture expects:
// a fail fixture produces findings for exactly its own check id, a pass
// fixture produces none.
package harness

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/bhassan89/terraform-sec-policy-pack/internal/catalog"
	"github.com/bhassan89/terraform-sec-policy-pack/internal/engine"
	"github.com/bhassan89/terraform-sec-policy-pack/internal/fixture"
)

// Outcome is the verdict for one fixture under one engine.
type Outcome struct {
	Fixture  string           `json:"fixture"`
	Engine   string           `json:"engine"`
	Expected []string         `json:"expected"`
	Got      []string         `json:"got"`
	Findings []engine.Finding `json:"findings,omitempty"`
	OK       bool             `json:"ok"`
	Reason   string           `json:"reason,omitempty"`
}

// Expected returns the ids a case should produce.
func Expected(c fixture.Case, byCode map[string]catalog.Check) ([]string, error) {
	chk, ok := byCode[c.Check]
	if !ok {
		return nil, fmt.Errorf("fixture %s: no check with short_code %q", c.Name(), c.Check)
	}
	if c.Kind == fixture.Pass {
		return []string{}, nil
	}
	return []string{chk.ID}, nil
}

// Evaluate compares findings against the expected ids. Several findings with
// the same id are fine (one per resource); any other id, a missing id, or a
// finding without an id is not.
func Evaluate(name, engineName string, expected []string, findings []engine.Finding) Outcome {
	got := ids(findings)
	o := Outcome{Fixture: name, Engine: engineName, Expected: expected, Got: got, Findings: findings}
	want := map[string]bool{}
	for _, id := range expected {
		want[id] = true
	}
	have := map[string]bool{}
	for _, id := range got {
		have[id] = true
	}
	var missing, extra []string
	for _, id := range expected {
		if !have[id] {
			missing = append(missing, id)
		}
	}
	for _, id := range got {
		if !want[id] {
			extra = append(extra, id)
		}
	}
	var reasons []string
	if len(missing) > 0 {
		reasons = append(reasons, "missing "+strings.Join(missing, ", "))
	}
	if len(extra) > 0 {
		reasons = append(reasons, "unexpected "+strings.Join(extra, ", "))
	}
	o.OK = len(reasons) == 0
	o.Reason = strings.Join(reasons, "; ")
	return o
}

func ids(findings []engine.Finding) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, f := range findings {
		id := f.ID
		if id == "" {
			id = "(no id)"
		}
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

// Coverage reports checks missing a pass or fail fixture.
func Coverage(checks []catalog.Check, cases []fixture.Case) []string {
	have := map[string]bool{}
	for _, c := range cases {
		have[c.Name()] = true
	}
	var gaps []string
	for _, chk := range checks {
		for _, k := range []fixture.Kind{fixture.Fail, fixture.Pass} {
			name := chk.ShortCode + "/" + string(k)
			if !have[name] {
				gaps = append(gaps, fmt.Sprintf("%s: no %s fixture (fixtures/%s)", chk.ID, k, name))
			}
		}
	}
	return gaps
}

// Run evaluates every case with every engine, at most `parallel` at a time.
// Outcomes come back in case order, then engine order.
func Run(ctx context.Context, cases []fixture.Case, checks []catalog.Check, engines []engine.Engine, parallel int) ([]Outcome, error) {
	byCode := catalog.ByShortCode(checks)
	expected := make([][]string, len(cases))
	for i, c := range cases {
		e, err := Expected(c, byCode)
		if err != nil {
			return nil, err
		}
		expected[i] = e
	}
	if parallel < 1 {
		parallel = 1
	}
	out := make([]Outcome, len(cases)*len(engines))
	sem := make(chan struct{}, parallel)
	var wg sync.WaitGroup
	for i, c := range cases {
		for j, eng := range engines {
			wg.Add(1)
			go func(slot int, c fixture.Case, eng engine.Engine, want []string) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				findings, err := eng.Run(ctx, c.Plan)
				if err != nil {
					out[slot] = Outcome{Fixture: c.Name(), Engine: eng.Name(), Expected: want, Got: []string{}, Reason: err.Error()}
					return
				}
				out[slot] = Evaluate(c.Name(), eng.Name(), want, findings)
			}(i*len(engines)+j, c, eng, expected[i])
		}
	}
	wg.Wait()
	return out, ctx.Err()
}
