// Package catalog reads check metadata from the "# METADATA" comment blocks at
// the top of each policy file. That block is the single place a check's id is
// written down: the policies read it back with rego.metadata.chain() and the
// fixture runner uses it to map a fixture directory to the id it should
// produce.
package catalog

import (
	"bufio"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Check is the part of a policy's metadata the harness cares about.
type Check struct {
	ID        string
	AVDID     string
	ShortCode string
	Title     string
	Severity  string
	Service   string
	Package   string
	File      string
}

// Load parses every non-test .rego file under dir and returns the checks
// sorted by id. Files without a custom.id (helper libraries) are skipped.
func Load(dir string) ([]Check, error) {
	var checks []Check
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".rego") || strings.HasSuffix(path, "_test.rego") {
			return nil
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		c, err := Parse(f)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if c.ID == "" {
			return nil
		}
		c.File = path
		checks = append(checks, c)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(checks, func(i, j int) bool { return checks[i].ID < checks[j].ID })
	if err := validate(checks); err != nil {
		return nil, err
	}
	return checks, nil
}

func validate(checks []Check) error {
	ids := map[string]string{}
	codes := map[string]string{}
	for _, c := range checks {
		if c.ShortCode == "" {
			return fmt.Errorf("%s: %s has no custom.short_code", c.File, c.ID)
		}
		if prev, ok := ids[c.ID]; ok {
			return fmt.Errorf("duplicate id %s in %s and %s", c.ID, prev, c.File)
		}
		if prev, ok := codes[c.ShortCode]; ok {
			return fmt.Errorf("duplicate short_code %s in %s and %s", c.ShortCode, prev, c.File)
		}
		ids[c.ID] = c.File
		codes[c.ShortCode] = c.File
	}
	return nil
}

// Parse reads the first METADATA block and the package line of one rego file.
//
// This is not a YAML parser. It understands the subset the policies use: a
// "custom:" section with scalar keys two spaces in, and scalar top-level keys.
// Block scalars (description: |) and lists are skipped.
func Parse(r io.Reader) (Check, error) {
	var c Check
	sc := bufio.NewScanner(r)
	inMeta, seenMeta := false, false
	section := ""
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "package ") {
			c.Package = strings.TrimSpace(strings.TrimPrefix(line, "package "))
			break
		}
		if strings.TrimSpace(line) == "# METADATA" && !seenMeta {
			inMeta, seenMeta = true, true
			continue
		}
		if !inMeta {
			continue
		}
		if !strings.HasPrefix(line, "#") {
			inMeta = false
			continue
		}
		body := strings.TrimPrefix(strings.TrimPrefix(line, "#"), " ")
		indent := len(body) - len(strings.TrimLeft(body, " "))
		key, val, ok := strings.Cut(strings.TrimSpace(body), ":")
		if !ok || strings.HasPrefix(strings.TrimSpace(body), "-") {
			continue
		}
		val = unquote(strings.TrimSpace(val))
		switch {
		case indent == 0:
			section = key
			if key == "title" {
				c.Title = val
			}
		case indent == 2 && section == "custom":
			switch key {
			case "id":
				c.ID = val
			case "avd_id":
				c.AVDID = val
			case "short_code":
				c.ShortCode = val
			case "severity":
				c.Severity = val
			case "service":
				c.Service = val
			}
		}
	}
	if err := sc.Err(); err != nil {
		return c, err
	}
	if seenMeta && c.Package == "" {
		return c, fmt.Errorf("METADATA without a package line")
	}
	return c, nil
}

func unquote(s string) string {
	if len(s) >= 2 && (s[0] == '"' && s[len(s)-1] == '"' || s[0] == '\'' && s[len(s)-1] == '\'') {
		return s[1 : len(s)-1]
	}
	return s
}

// ByShortCode indexes checks by short_code, which is also the fixture
// directory name.
func ByShortCode(checks []Check) map[string]Check {
	m := make(map[string]Check, len(checks))
	for _, c := range checks {
		m[c.ShortCode] = c
	}
	return m
}
