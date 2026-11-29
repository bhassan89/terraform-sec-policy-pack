// Package engine runs conftest or trivy on one plan file and turns their JSON
// output into findings. Parsing is separate from running so it can be tested
// without either binary installed.
package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

// Finding is one failed check on one resource.
type Finding struct {
	ID      string `json:"id"`
	Message string `json:"message"`
	Address string `json:"address,omitempty"`
}

// Engine evaluates the policy pack against a plan file.
type Engine interface {
	Name() string
	Run(ctx context.Context, plan string) ([]Finding, error)
}

// ExecFunc runs a command and returns stdout, stderr and the error from Wait.
// Tests swap it out.
type ExecFunc func(ctx context.Context, name string, args ...string) (stdout, stderr []byte, err error)

// DefaultExec runs the command with os/exec.
func DefaultExec(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	var out, errb bytes.Buffer
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout = &out
	cmd.Stderr = &errb
	err := cmd.Run()
	return out.Bytes(), errb.Bytes(), err
}

// Conftest runs `conftest test --all-namespaces -o json`.
type Conftest struct {
	Bin      string
	Policies string
	Exec     ExecFunc
}

func (c Conftest) Name() string { return "conftest" }

func (c Conftest) Args(plan string) []string {
	return []string{"test", "--all-namespaces", "--no-color", "-o", "json", "-p", c.Policies, plan}
}

func (c Conftest) Run(ctx context.Context, plan string) ([]Finding, error) {
	stdout, stderr, err := runWith(c.Exec)(ctx, binOr(c.Bin, "conftest"), c.Args(plan)...)
	// conftest exits 1 when there are failures, so the exit code alone doesn't
	// tell a policy violation from a broken policy. Valid JSON on stdout does.
	findings, perr := ParseConftest(stdout)
	if perr != nil {
		return nil, commandError("conftest", err, stderr, perr)
	}
	return findings, nil
}

// Trivy runs `trivy config` with the policy pack as custom checks. The json
// misconfig scanner hands the plan to the checks as-is; the default
// terraformplan scanner would convert it to Trivy's cloud model first.
type Trivy struct {
	Bin       string
	Policies  string
	Namespace string
	Exec      ExecFunc
}

func (t Trivy) Name() string { return "trivy" }

func (t Trivy) Args(plan string) []string {
	ns := t.Namespace
	if ns == "" {
		ns = "tfpp"
	}
	return []string{
		"config", "--quiet", "--skip-check-update",
		"--misconfig-scanners", "json",
		"--config-check", t.Policies,
		"--check-namespaces", ns,
		"--format", "json",
		plan,
	}
}

func (t Trivy) Run(ctx context.Context, plan string) ([]Finding, error) {
	stdout, stderr, err := runWith(t.Exec)(ctx, binOr(t.Bin, "trivy"), t.Args(plan)...)
	if err != nil {
		return nil, commandError("trivy", err, stderr, nil)
	}
	findings, perr := ParseTrivy(stdout)
	if perr != nil {
		return nil, commandError("trivy", nil, stderr, perr)
	}
	return findings, nil
}

func runWith(f ExecFunc) ExecFunc {
	if f == nil {
		return DefaultExec
	}
	return f
}

func binOr(bin, def string) string {
	if bin == "" {
		return def
	}
	return bin
}

func commandError(name string, runErr error, stderr []byte, parseErr error) error {
	msg := strings.TrimSpace(string(stderr))
	var errs []error
	if runErr != nil {
		errs = append(errs, runErr)
	}
	if parseErr != nil {
		errs = append(errs, parseErr)
	}
	if msg != "" {
		return fmt.Errorf("%s: %w: %s", name, errors.Join(errs...), msg)
	}
	return fmt.Errorf("%s: %w", name, errors.Join(errs...))
}

type conftestResult struct {
	Filename  string            `json:"filename"`
	Namespace string            `json:"namespace"`
	Failures  []conftestFailure `json:"failures"`
}

type conftestFailure struct {
	Msg      string         `json:"msg"`
	Metadata map[string]any `json:"metadata"`
}

// ParseConftest reads `conftest test -o json` output. The check id comes from
// the "id" key the policies put in their deny objects, which conftest passes
// through as metadata.
func ParseConftest(data []byte) ([]Finding, error) {
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return nil, errors.New("empty output")
	}
	var results []conftestResult
	if err := json.Unmarshal(data, &results); err != nil {
		return nil, fmt.Errorf("parse conftest output: %w", err)
	}
	var out []Finding
	for _, r := range results {
		for _, f := range r.Failures {
			out = append(out, Finding{
				ID:      str(f.Metadata["id"]),
				Message: f.Msg,
				Address: str(f.Metadata["address"]),
			})
		}
	}
	return out, nil
}

type trivyReport struct {
	Results []struct {
		Target            string `json:"Target"`
		Misconfigurations []struct {
			ID      string `json:"ID"`
			AVDID   string `json:"AVDID"`
			Message string `json:"Message"`
			Status  string `json:"Status"`
		} `json:"Misconfigurations"`
	} `json:"Results"`
}

// ParseTrivy reads `trivy config --format json` output. Only FAIL entries
// count; --include-non-failures would add PASS ones.
func ParseTrivy(data []byte) ([]Finding, error) {
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return nil, errors.New("empty output")
	}
	var rep trivyReport
	if err := json.Unmarshal(data, &rep); err != nil {
		return nil, fmt.Errorf("parse trivy output: %w", err)
	}
	var out []Finding
	for _, r := range rep.Results {
		for _, m := range r.Misconfigurations {
			if m.Status != "" && m.Status != "FAIL" {
				continue
			}
			id := m.ID
			if id == "" {
				id = m.AVDID
			}
			out = append(out, Finding{ID: id, Message: m.Message, Address: addressFromMessage(m.Message)})
		}
	}
	return out, nil
}

// Trivy drops extra keys from deny objects, so the resource address is only in
// the message ("aws_s3_bucket.data: versioning is not enabled").
func addressFromMessage(msg string) string {
	addr, _, ok := strings.Cut(msg, ": ")
	if !ok || strings.ContainsAny(addr, " \t") {
		return ""
	}
	return addr
}

func str(v any) string {
	s, _ := v.(string)
	return s
}
