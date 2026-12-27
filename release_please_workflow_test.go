package cloudflaresecrets

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReleasePleaseWorkflowConcurrency(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile(filepath.Join(".github", "workflows", "release-please.yml"))
	if err != nil {
		t.Fatalf("read release-please.yml: %v", err)
	}

	var (
		hasConcurrency   bool
		inConcurrency    bool
		group            string
		cancelInProgress string
	)

	for line := range strings.SplitSeq(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		indent := len(line) - len(strings.TrimLeft(line, " "))
		if indent == 0 {
			if trimmed == "concurrency:" {
				hasConcurrency = true
				inConcurrency = true
				continue
			}
			if inConcurrency {
				break
			}
			continue
		}

		if !inConcurrency {
			continue
		}

		key, rest, ok := strings.Cut(trimmed, ":")
		if !ok {
			continue
		}
		val := strings.TrimSpace(rest)
		if hashIdx := strings.Index(val, " #"); hashIdx >= 0 {
			val = strings.TrimSpace(val[:hashIdx])
		}
		val = strings.Trim(val, `"'`)

		switch strings.TrimSpace(key) {
		case "group":
			group = val
		case "cancel-in-progress":
			cancelInProgress = val
		}
	}

	if !hasConcurrency {
		t.Fatal("release-please.yml must define a workflow-level concurrency block")
	}
	if group != "release-please" {
		t.Fatalf("release-please.yml concurrency.group = %q, want %q", group, "release-please")
	}
	if cancelInProgress != "false" {
		t.Fatalf("release-please.yml concurrency.cancel-in-progress = %q, want %q", cancelInProgress, "false")
	}
}
