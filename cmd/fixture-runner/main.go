// fixture-runner runs the policy pack over every fixture plan and checks that
// fail fixtures trip exactly their own check and pass fixtures trip nothing.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"regexp"
	"runtime"
	"text/tabwriter"

	"github.com/bhassan89/terraform-sec-policy-pack/internal/catalog"
	"github.com/bhassan89/terraform-sec-policy-pack/internal/engine"
	"github.com/bhassan89/terraform-sec-policy-pack/internal/fixture"
	"github.com/bhassan89/terraform-sec-policy-pack/internal/harness"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr, nil))
}

type options struct {
	fixtures  string
	policies  string
	conftest  string
	trivy     bool
	trivyBin  string
	namespace string
	filter    string
	output    string
	parallel  int
	verbose   bool
}

// run is main without the process exit. exec is nil outside tests.
func run(ctx context.Context, args []string, stdout, stderr io.Writer, exec engine.ExecFunc) int {
	fs := flag.NewFlagSet("fixture-runner", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var o options
	fs.StringVar(&o.fixtures, "fixtures", "fixtures", "fixture root, laid out as <short_code>/{pass,fail}/plan.json")
	fs.StringVar(&o.policies, "policies", "policies", "policy directory")
	fs.StringVar(&o.conftest, "conftest", "conftest", "conftest binary")
	fs.BoolVar(&o.trivy, "trivy", false, "also run trivy config with the policies as custom checks")
	fs.StringVar(&o.trivyBin, "trivy-bin", "trivy", "trivy binary")
	fs.StringVar(&o.namespace, "namespace", "tfpp", "rego package prefix passed to trivy --check-namespaces")
	fs.StringVar(&o.filter, "run", "", "only fixtures whose name (check/kind) matches this regexp")
	fs.StringVar(&o.output, "o", "text", "output format: text or json")
	fs.IntVar(&o.parallel, "j", runtime.NumCPU(), "fixtures to evaluate in parallel")
	fs.BoolVar(&o.verbose, "v", false, "print findings for every fixture, not just failures")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if o.output != "text" && o.output != "json" {
		fmt.Fprintf(stderr, "unknown output format %q\n", o.output)
		return 2
	}

	checks, err := catalog.Load(o.policies)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	cases, err := fixture.Discover(o.fixtures)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}

	gaps := []string{}
	if o.filter == "" {
		gaps = append(gaps, harness.Coverage(checks, cases)...)
	} else {
		re, err := regexp.Compile(o.filter)
		if err != nil {
			fmt.Fprintf(stderr, "bad -run: %v\n", err)
			return 2
		}
		var kept []fixture.Case
		for _, c := range cases {
			if re.MatchString(c.Name()) {
				kept = append(kept, c)
			}
		}
		cases = kept
	}
	if len(cases) == 0 {
		fmt.Fprintln(stderr, "no fixtures matched")
		return 2
	}

	engines := []engine.Engine{engine.Conftest{Bin: o.conftest, Policies: o.policies, Exec: exec}}
	if o.trivy {
		engines = append(engines, engine.Trivy{Bin: o.trivyBin, Policies: o.policies, Namespace: o.namespace, Exec: exec})
	}

	outcomes, err := harness.Run(ctx, cases, checks, engines, o.parallel)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}

	failed := len(gaps)
	for _, oc := range outcomes {
		if !oc.OK {
			failed++
		}
	}

	if o.output == "json" {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(struct {
			Checks   int               `json:"checks"`
			Outcomes []harness.Outcome `json:"outcomes"`
			Gaps     []string          `json:"coverage_gaps"`
			Failed   int               `json:"failed"`
		}{len(checks), outcomes, gaps, failed})
	} else {
		printText(stdout, outcomes, gaps, o.verbose)
		fmt.Fprintf(stdout, "\n%d checks, %d fixtures, %d engine(s): %d ok, %d failed\n",
			len(checks), len(cases), len(engines), len(outcomes)-countBad(outcomes), failed)
	}
	if failed > 0 {
		return 1
	}
	return 0
}

func countBad(outcomes []harness.Outcome) int {
	n := 0
	for _, o := range outcomes {
		if !o.OK {
			n++
		}
	}
	return n
}

func printText(w io.Writer, outcomes []harness.Outcome, gaps []string, verbose bool) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, o := range outcomes {
		status := "ok"
		if !o.OK {
			status = "FAIL"
		}
		got := "-"
		if len(o.Got) > 0 {
			got = fmt.Sprint(o.Got)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", status, o.Engine, o.Fixture, got, o.Reason)
		if verbose || !o.OK {
			for _, f := range o.Findings {
				fmt.Fprintf(tw, "\t\t  %s\t%s\t\n", f.ID, f.Message)
			}
		}
	}
	tw.Flush()
	for _, g := range gaps {
		fmt.Fprintf(w, "FAIL coverage: %s\n", g)
	}
}
