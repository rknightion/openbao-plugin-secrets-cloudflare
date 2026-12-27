package cloudflaresecrets

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
)

type renovateConfig struct {
	CustomManagers []renovateCustomManager `json:"customManagers"`
}

type renovateCustomManager struct {
	CustomType             string   `json:"customType"`
	ManagerFilePatterns    []string `json:"managerFilePatterns"`
	MatchStrings           []string `json:"matchStrings"`
	ExtractVersionTemplate string   `json:"extractVersionTemplate"`
}

type expectedRenovatePin struct {
	depName      string
	datasource   string
	currentValue string
	versioning   string
}

func compileRenovateRegex(t *testing.T, expr string) *regexp.Regexp {
	t.Helper()
	re2Expr := strings.ReplaceAll(expr, "(?<", "(?P<")
	compiled, err := regexp.Compile(re2Expr)
	if err != nil {
		t.Fatalf("compile regex %q (as %q): %v", expr, re2Expr, err)
	}
	return compiled
}

func filePatternMatches(t *testing.T, patterns []string, path string) bool {
	t.Helper()
	for _, pat := range patterns {
		if !strings.HasPrefix(pat, "/") || !strings.HasSuffix(pat, "/") || len(pat) < 2 {
			t.Fatalf("expected slash-delimited regex file pattern, got %q", pat)
		}
		re := compileRenovateRegex(t, pat[1:len(pat)-1])
		if re.MatchString(path) {
			return true
		}
	}
	return false
}

func countRenovateComments(content string) int {
	n := 0
	for _, line := range strings.Split(content, "\n") {
		if strings.Contains(line, "# renovate:") {
			n++
		}
	}
	return n
}

func TestRenovateCustomManagersMatchPinnedTools(t *testing.T) {
	raw, err := os.ReadFile("renovate.json")
	if err != nil {
		t.Fatalf("read renovate.json: %v", err)
	}

	var rawMap map[string]any
	if err := json.Unmarshal(raw, &rawMap); err != nil {
		t.Fatalf("parse renovate.json object: %v", err)
	}
	var cfg renovateConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("parse renovate.json config: %v", err)
	}
	if len(cfg.CustomManagers) == 0 {
		t.Fatal("expected at least one customManager in renovate.json")
	}

	for i, mgr := range cfg.CustomManagers {
		if mgr.CustomType != "regex" {
			t.Fatalf("customManagers[%d].customType = %q, want regex", i, mgr.CustomType)
		}
		if mgr.ExtractVersionTemplate == "" {
			t.Fatalf("customManagers[%d].extractVersionTemplate is empty", i)
		}
		evRe := compileRenovateRegex(t, mgr.ExtractVersionTemplate)
		vIdx := evRe.SubexpIndex("version")
		if vIdx < 0 {
			t.Fatalf("customManagers[%d].extractVersionTemplate missing (?<version>...) group", i)
		}
		for _, sample := range []struct {
			tag  string
			want string
		}{
			{tag: "v2.7.3", want: "2.7.3"},
			{tag: "2.7.3", want: "2.7.3"},
		} {
			m := evRe.FindStringSubmatch(sample.tag)
			if m == nil || m[vIdx] != sample.want {
				t.Fatalf("extractVersionTemplate on %q = %v, want %q", sample.tag, m, sample.want)
			}
		}
	}

	// Ensure no customManager uses the unsupported top-level extractVersion field.
	if rawManagers, ok := rawMap["customManagers"].([]any); ok {
		for i, item := range rawManagers {
			obj, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if _, hasUnsupported := obj["extractVersion"]; hasUnsupported {
				t.Fatalf("customManagers[%d] uses unsupported field extractVersion; use extractVersionTemplate", i)
			}
		}
	}

	expectedByFile := map[string][]expectedRenovatePin{
		"justfile": {
			{depName: "golangci/golangci-lint", datasource: "github-releases", currentValue: "2.15.0"},
			{depName: "golang.org/x/tools", datasource: "go", currentValue: "0.53.0"},
			{depName: "golang.org/x/vuln", datasource: "go", currentValue: "1.10.0"},
			{depName: "openbao/openbao", datasource: "github-releases", currentValue: "2.7.3"},
		},
		".github/workflows/ci.yml": {
			{depName: "openbao/openbao", datasource: "github-releases", currentValue: "2.7.3"},
		},
	}

	baoMatches := make(map[string]expectedRenovatePin)

	for filePath, wantPins := range expectedByFile {
		data, err := os.ReadFile(filePath)
		if err != nil {
			t.Fatalf("read %s: %v", filePath, err)
		}
		content := string(data)
		annotations := countRenovateComments(content)

		var got []expectedRenovatePin
		for _, mgr := range cfg.CustomManagers {
			if !filePatternMatches(t, mgr.ManagerFilePatterns, filePath) {
				continue
			}
			for _, ms := range mgr.MatchStrings {
				re := compileRenovateRegex(t, ms)
				dsIdx := re.SubexpIndex("datasource")
				depIdx := re.SubexpIndex("depName")
				valIdx := re.SubexpIndex("currentValue")
				verIdx := re.SubexpIndex("versioning")
				if dsIdx < 0 || depIdx < 0 || valIdx < 0 {
					t.Fatalf("%s matcher %q missing required capture groups", filePath, ms)
				}
				for _, match := range re.FindAllStringSubmatch(content, -1) {
					versioning := ""
					if verIdx >= 0 {
						versioning = match[verIdx]
					}
					got = append(got, expectedRenovatePin{
						depName:      match[depIdx],
						datasource:   match[dsIdx],
						currentValue: match[valIdx],
						versioning:   versioning,
					})
				}
			}
		}

		if len(got) != annotations {
			t.Fatalf("%s matched %d pins, but file has %d '# renovate:' annotations", filePath, len(got), annotations)
		}
		if len(got) != len(wantPins) {
			t.Fatalf("%s matched %+v, want %+v", filePath, got, wantPins)
		}
		for i := range wantPins {
			if got[i] != wantPins[i] {
				t.Errorf("%s pin[%d] = %+v, want %+v", filePath, i, got[i], wantPins[i])
			}
			if got[i].depName == "openbao/openbao" {
				baoMatches[filePath] = got[i]
			}
		}
	}

	if baoMatches["justfile"] != baoMatches[".github/workflows/ci.yml"] {
		t.Fatalf("openbao pin mismatch between justfile (%+v) and ci.yml (%+v)",
			baoMatches["justfile"], baoMatches[".github/workflows/ci.yml"])
	}
}
