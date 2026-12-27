package cloudflaresecrets

import (
	"cmp"
	"encoding/json"
	"os"
	"regexp"
	"slices"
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

type renovateDepKey struct {
	depName    string
	datasource string
}

type matchedRenovatePin struct {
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

func loadAndValidateRenovateConfig(t *testing.T) renovateConfig {
	t.Helper()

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
		if evRe.SubexpIndex("version") < 0 {
			t.Fatalf("customManagers[%d].extractVersionTemplate missing (?<version>...) group", i)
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

	return cfg
}

func extractRenovatePins(t *testing.T, cfg renovateConfig, filePath, content string) []matchedRenovatePin {
	t.Helper()

	var got []matchedRenovatePin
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
				got = append(got, matchedRenovatePin{
					depName:      match[depIdx],
					datasource:   match[dsIdx],
					currentValue: match[valIdx],
					versioning:   versioning,
				})
			}
		}
	}
	return got
}

func applyExtractVersionTemplate(t *testing.T, template, rawTag string) string {
	t.Helper()

	evRe := compileRenovateRegex(t, template)
	vIdx := evRe.SubexpIndex("version")
	m := evRe.FindStringSubmatch(rawTag)
	if m == nil {
		t.Fatalf("extractVersionTemplate %q did not match %q", template, rawTag)
	}
	return m[vIdx]
}

func compareDepKeys(a, b renovateDepKey) int {
	if c := cmp.Compare(a.depName, b.depName); c != 0 {
		return c
	}
	return cmp.Compare(a.datasource, b.datasource)
}

func TestRenovateCustomManagersMatchPinnedTools(t *testing.T) {
	cfg := loadAndValidateRenovateConfig(t)

	t.Run("live_pinned_tools", func(t *testing.T) {
		semverPattern := regexp.MustCompile(`^v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$`)
		expectedDepsByFile := map[string][]renovateDepKey{
			"justfile": {
				{depName: "golangci/golangci-lint", datasource: "github-releases"},
				{depName: "golang.org/x/tools", datasource: "go"},
				{depName: "golang.org/x/vuln", datasource: "go"},
				{depName: "openbao/openbao", datasource: "github-releases"},
			},
			".github/workflows/ci.yml": {
				{depName: "openbao/openbao", datasource: "github-releases"},
			},
		}

		baoMatches := make(map[string]matchedRenovatePin)

		for filePath, wantDeps := range expectedDepsByFile {
			data, err := os.ReadFile(filePath)
			if err != nil {
				t.Fatalf("read %s: %v", filePath, err)
			}
			content := string(data)
			annotations := countRenovateComments(content)
			got := extractRenovatePins(t, cfg, filePath, content)

			if len(got) != annotations {
				t.Fatalf("%s matched %d pins, but file has %d '# renovate:' annotations", filePath, len(got), annotations)
			}

			gotDeps := make([]renovateDepKey, 0, len(got))
			for _, pin := range got {
				if pin.currentValue == "" || !semverPattern.MatchString(pin.currentValue) {
					t.Errorf("%s pin (%s, %s) has invalid currentValue %q",
						filePath, pin.depName, pin.datasource, pin.currentValue)
				}
				gotDeps = append(gotDeps, renovateDepKey{
					depName:    pin.depName,
					datasource: pin.datasource,
				})
				if pin.depName == "openbao/openbao" {
					baoMatches[filePath] = pin
				}
			}

			wantSorted := slices.Clone(wantDeps)
			slices.SortFunc(gotDeps, compareDepKeys)
			slices.SortFunc(wantSorted, compareDepKeys)
			if !slices.Equal(gotDeps, wantSorted) {
				t.Errorf("%s matched deps = %+v, want %+v", filePath, gotDeps, wantSorted)
			}
		}

		baoJustfile, okJustfile := baoMatches["justfile"]
		baoCI, okCI := baoMatches[".github/workflows/ci.yml"]
		if !okJustfile || !okCI {
			t.Fatalf("expected openbao/openbao pin in both justfile (%v) and ci.yml (%v)", okJustfile, okCI)
		}
		if baoJustfile != baoCI {
			t.Fatalf("openbao pin mismatch between justfile (%+v) and ci.yml (%+v)", baoJustfile, baoCI)
		}
	})

	t.Run("synthetic_fixtures", func(t *testing.T) {
		for i, mgr := range cfg.CustomManagers {
			for _, sample := range []struct {
				tag  string
				want string
			}{
				{tag: "v1.2.3", want: "1.2.3"},
				{tag: "1.2.3", want: "1.2.3"},
				{tag: "v0.9.1-rc.1", want: "0.9.1-rc.1"},
			} {
				if got := applyExtractVersionTemplate(t, mgr.ExtractVersionTemplate, sample.tag); got != sample.want {
					t.Fatalf("customManagers[%d].extractVersionTemplate(%q) = %q, want %q",
						i, sample.tag, got, sample.want)
				}
			}
		}

		fixtureCases := []struct {
			name     string
			filePath string
			content  string
			want     []matchedRenovatePin
		}{
			{
				name:     "justfile_pins_with_lf_and_crlf",
				filePath: "justfile",
				content: strings.Join([]string{
					"# renovate: datasource=github-releases depName=example/linter",
					`linter_version := "1.2.3"`,
					"",
					"# renovate: datasource=go depName=example.com/tools versioning=semver\r",
					`tools_version := "0.9.1-rc.1"`,
				}, "\n"),
				want: []matchedRenovatePin{
					{depName: "example/linter", datasource: "github-releases", currentValue: "1.2.3"},
					{depName: "example.com/tools", datasource: "go", currentValue: "0.9.1-rc.1", versioning: "semver"},
				},
			},
			{
				name:     "ci_yml_matrix_entries",
				filePath: ".github/workflows/ci.yml",
				content: strings.Join([]string{
					"    strategy:",
					"      matrix:",
					"        bao_version:",
					"          # renovate: datasource=github-releases depName=openbao/openbao",
					"          - '9.8.7'",
					"          # renovate: datasource=github-releases depName=example/double-quoted",
					`          - "4.5.6"`,
					"          # renovate: datasource=github-releases depName=example/unquoted versioning=loose",
					"          - 1.0.0",
				}, "\n"),
				want: []matchedRenovatePin{
					{depName: "openbao/openbao", datasource: "github-releases", currentValue: "9.8.7"},
					{depName: "example/double-quoted", datasource: "github-releases", currentValue: "4.5.6"},
					{depName: "example/unquoted", datasource: "github-releases", currentValue: "1.0.0", versioning: "loose"},
				},
			},
		}

		for _, tc := range fixtureCases {
			t.Run(tc.name, func(t *testing.T) {
				got := extractRenovatePins(t, cfg, tc.filePath, tc.content)
				if !slices.Equal(got, tc.want) {
					t.Fatalf("extractRenovatePins(%s) = %+v, want %+v", tc.filePath, got, tc.want)
				}
			})
		}
	})
}
