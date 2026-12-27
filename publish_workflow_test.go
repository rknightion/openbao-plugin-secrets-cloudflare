package cloudflaresecrets

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type publishWorkflowStep struct {
	name string
	id   string
	cond string
	uses string
	run  string
	env  map[string]string
	with map[string]string
}

func parsePublishJobSteps(t *testing.T, content string) []publishWorkflowStep {
	t.Helper()
	return parseWorkflowJobSteps(t, content, "publish")
}

func parseWorkflowJobSteps(t *testing.T, content, jobName string) []publishWorkflowStep {
	t.Helper()

	lines := strings.Split(content, "\n")
	inJob := false
	inSteps := false
	inRun := false
	runIndent := 0
	section := ""
	targetHeader := jobName + ":"

	var steps []publishWorkflowStep
	var current *publishWorkflowStep

	flush := func() {
		if current != nil {
			steps = append(steps, *current)
			current = nil
		}
		inRun = false
		runIndent = 0
		section = ""
	}

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		indent := len(line) - len(strings.TrimLeft(line, " "))

		if !inJob {
			if indent == 2 && trimmed == targetHeader {
				inJob = true
			}
			continue
		}

		if inRun {
			if trimmed == "" || indent >= runIndent {
				current.run += strings.TrimPrefix(line, strings.Repeat(" ", runIndent)) + "\n"
				continue
			}
			inRun = false
		}

		if trimmed != "" && !strings.HasPrefix(trimmed, "#") && indent <= 2 {
			break
		}

		if !inSteps {
			if indent == 4 && trimmed == "steps:" {
				inSteps = true
			}
			continue
		}

		if trimmed != "" && !strings.HasPrefix(trimmed, "#") && indent <= 4 {
			break
		}

		if indent == 6 && strings.HasPrefix(trimmed, "- ") {
			flush()
			current = &publishWorkflowStep{
				env:  make(map[string]string),
				with: make(map[string]string),
			}
			rest := strings.TrimSpace(strings.TrimPrefix(trimmed, "- "))
			assignPublishStepField(current, rest)
			continue
		}

		if current == nil || trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		if indent == 8 {
			section = ""
			switch trimmed {
			case "run: |":
				inRun = true
				runIndent = 10
			case "env:":
				section = "env"
			case "with:":
				section = "with"
			default:
				assignPublishStepField(current, trimmed)
			}
			continue
		}

		if indent == 10 && section != "" {
			if k, v, ok := strings.Cut(trimmed, ":"); ok {
				k = strings.TrimSpace(k)
				v = strings.TrimSpace(v)
				switch section {
				case "env":
					current.env[k] = v
				case "with":
					current.with[k] = v
				}
			}
		}
	}

	flush()
	return steps
}

func assignPublishStepField(step *publishWorkflowStep, field string) {
	switch {
	case strings.HasPrefix(field, "name:"):
		step.name = strings.TrimSpace(strings.TrimPrefix(field, "name:"))
	case strings.HasPrefix(field, "id:"):
		step.id = strings.TrimSpace(strings.TrimPrefix(field, "id:"))
	case strings.HasPrefix(field, "if:"):
		step.cond = strings.TrimSpace(strings.TrimPrefix(field, "if:"))
	case strings.HasPrefix(field, "uses:"):
		step.uses = strings.TrimSpace(strings.TrimPrefix(field, "uses:"))
	case strings.HasPrefix(field, "run:"):
		step.run += strings.TrimSpace(strings.TrimPrefix(field, "run:")) + "\n"
	}
}

func findPublishStep(steps []publishWorkflowStep, name string) (int, publishWorkflowStep, bool) {
	for i, step := range steps {
		if step.name == name {
			return i, step, true
		}
	}
	return -1, publishWorkflowStep{}, false
}

func TestPublishWorkflowOverwriteGuard(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile(filepath.Join(".github", "workflows", "publish.yml"))
	if err != nil {
		t.Fatalf("read publish.yml: %v", err)
	}
	steps := parsePublishJobSteps(t, string(raw))
	if len(steps) == 0 {
		t.Fatal("publish.yml has no steps in publish job")
	}

	guardIdx, guardStep, ok := findPublishStep(steps, "Check existing release and image artifacts")
	if !ok {
		t.Fatal("publish.yml publish job must define 'Check existing release and image artifacts' step")
	}
	if guardStep.id != "guard" {
		t.Fatalf("guard step id = %q, want %q", guardStep.id, "guard")
	}
	if strings.TrimSpace(guardStep.run) == "" {
		t.Fatal("guard step must have a run script")
	}

	loginIdx := -1
	for i, s := range steps {
		if strings.HasPrefix(s.uses, "docker/login-action@") {
			loginIdx = i
			break
		}
	}
	if loginIdx < 0 || guardIdx <= loginIdx {
		t.Fatalf("guard step (index %d) must run after docker/login-action (index %d)", guardIdx, loginIdx)
	}

	pushIdx, pushStep, ok := findPublishStep(steps, "Build and push image")
	if !ok {
		t.Fatal("publish.yml missing 'Build and push image' step")
	}
	if guardIdx >= pushIdx {
		t.Fatalf("guard step (index %d) must run before 'Build and push image' (index %d)", guardIdx, pushIdx)
	}
	if pushStep.cond != "steps.guard.outputs.publish_image == 'true'" {
		t.Fatalf("Build and push image if = %q, want publish_image guard", pushStep.cond)
	}

	indexIdx, indexStep, ok := findPublishStep(steps, "Tag the image index with the arm64 variant")
	if !ok {
		t.Fatal("publish.yml missing 'Tag the image index with the arm64 variant' step")
	}
	if indexIdx <= pushIdx {
		t.Fatalf("Tag step (index %d) must run after push step (index %d)", indexIdx, pushIdx)
	}
	if indexStep.cond != "steps.guard.outputs.publish_image == 'true'" {
		t.Fatalf("Tag step if = %q, want publish_image guard", indexStep.cond)
	}

	verifyIdx, verifyStep, ok := findPublishStep(steps, "Verify pushed image matches checksums.txt")
	if !ok {
		t.Fatal("publish.yml missing 'Verify pushed image matches checksums.txt' step")
	}
	if verifyStep.cond != "" {
		t.Fatalf("Verify step must run unconditionally to validate existing GHCR images during partial recovery; got if = %q", verifyStep.cond)
	}

	imgAttestIdx, imgAttestStep, ok := findPublishStep(steps, "Attest image build provenance")
	if !ok {
		t.Fatal("publish.yml missing 'Attest image build provenance' step")
	}
	if !strings.Contains(imgAttestStep.cond, "steps.guard.outputs.publish_image == 'true'") {
		t.Fatalf("Attest image build provenance must be gated on publish_image; got if = %q", imgAttestStep.cond)
	}

	binAttestIdx, binAttestStep, ok := findPublishStep(steps, "Attest binary build provenance")
	if !ok {
		t.Fatal("publish.yml missing 'Attest binary build provenance' step")
	}
	if !strings.Contains(binAttestStep.cond, "steps.guard.outputs.upload_assets == 'true'") {
		t.Fatalf("Attest binary build provenance must be gated on upload_assets; got if = %q", binAttestStep.cond)
	}
	if verifyIdx >= binAttestIdx || verifyIdx >= imgAttestIdx {
		t.Fatalf("Verify step (index %d) must run before attestations (image=%d, binary=%d)", verifyIdx, imgAttestIdx, binAttestIdx)
	}

	uploadIdx, uploadStep, ok := findPublishStep(steps, "Attach binaries, licence files and checksums to the release")
	if !ok {
		t.Fatal("publish.yml missing release upload step")
	}
	if uploadIdx <= verifyIdx {
		t.Fatalf("upload step (index %d) must run after verify step (index %d)", uploadIdx, verifyIdx)
	}
	if uploadStep.cond != "steps.guard.outputs.upload_assets == 'true'" {
		t.Fatalf("upload step if = %q, want upload_assets guard", uploadStep.cond)
	}
	if strings.Contains(uploadStep.run, "--clobber") {
		t.Fatal("release upload step must not pass --clobber")
	}
	if !strings.Contains(uploadStep.run, "gh release upload") {
		t.Fatal("release upload step must invoke gh release upload")
	}

	autoRC, err := os.ReadFile(filepath.Join(".github", "workflows", "auto-rc.yml"))
	if err != nil {
		t.Fatalf("read auto-rc.yml: %v", err)
	}
	for _, want := range []string{
		"uses: ./.github/workflows/publish.yml",
		"contents: write",
		"packages: write",
		"id-token: write",
		"attestations: write",
	} {
		if !strings.Contains(string(autoRC), want) {
			t.Fatalf("auto-rc.yml missing %q", want)
		}
	}

	allAssets := []string{
		"openbao-plugin-secrets-cloudflare_linux_amd64",
		"openbao-plugin-secrets-cloudflare_linux_arm64",
		"checksums.txt",
		"LICENCE.md",
		"NOTICE",
	}

	cases := []struct {
		name              string
		tag               string
		isDraft           bool
		existingAssets    map[string]string
		ghViewExit        int
		ghViewErr         string
		dockerInspectExit int
		dockerInspectErr  string
		wantGuardErr      bool
		wantPublishImage  string
		wantUploadAssets  string
		wantUploaded      []string
	}{
		{
			name:              "fresh stable release publishes image and all assets",
			tag:               "v0.5.0",
			isDraft:           false,
			dockerInspectExit: 1,
			dockerInspectErr:  "ERROR: ghcr.io/rknightion/openbao-plugin-secrets-cloudflare:v0.5.0: not found",
			wantPublishImage:  "true",
			wantUploadAssets:  "true",
			wantUploaded:      allAssets,
		},
		{
			name:              "fresh auto-rc prerelease publishes image and all assets",
			tag:               "v0.5.0-rc.1",
			isDraft:           false,
			dockerInspectExit: 1,
			dockerInspectErr:  "ERROR: ghcr.io/rknightion/openbao-plugin-secrets-cloudflare:v0.5.0-rc.1: not found",
			wantPublishImage:  "true",
			wantUploadAssets:  "true",
			wantUploaded:      allAssets,
		},
		{
			name:              "already published stable release is refused",
			tag:               "v0.5.0",
			isDraft:           false,
			existingAssets:    matchingAssetMap(allAssets),
			dockerInspectExit: 0,
			wantGuardErr:      true,
		},
		{
			name:              "already published RC release is refused",
			tag:               "v0.5.0-rc.1",
			isDraft:           false,
			existingAssets:    matchingAssetMap(allAssets),
			dockerInspectExit: 0,
			wantGuardErr:      true,
		},
		{
			name:              "partial recovery with existing GHCR tag and zero release assets",
			tag:               "v0.5.0",
			isDraft:           false,
			dockerInspectExit: 0,
			wantPublishImage:  "false",
			wantUploadAssets:  "true",
			wantUploaded:      allAssets,
		},
		{
			name:    "partial recovery with existing GHCR tag and subset of matching release assets",
			tag:     "v0.5.0",
			isDraft: false,
			existingAssets: matchingAssetMap([]string{
				"openbao-plugin-secrets-cloudflare_linux_amd64",
				"openbao-plugin-secrets-cloudflare_linux_arm64",
			}),
			dockerInspectExit: 0,
			wantPublishImage:  "false",
			wantUploadAssets:  "true",
			wantUploaded:      []string{"checksums.txt", "LICENCE.md", "NOTICE"},
		},
		{
			name:              "partial recovery with all matching release assets and missing GHCR tag",
			tag:               "v0.5.0",
			isDraft:           false,
			existingAssets:    matchingAssetMap(allAssets),
			dockerInspectExit: 1,
			dockerInspectErr:  "ERROR: failed to resolve source metadata: manifest unknown",
			wantPublishImage:  "true",
			wantUploadAssets:  "false",
		},
		{
			name:    "partial recovery fails when existing release asset differs from build",
			tag:     "v0.5.0",
			isDraft: false,
			existingAssets: map[string]string{
				"checksums.txt": "different-content\n",
			},
			dockerInspectExit: 1,
			dockerInspectErr:  "ERROR: not found",
			wantGuardErr:      true,
		},
		{
			name:              "draft release with no artifacts is allowed",
			tag:               "v0.5.0",
			isDraft:           true,
			dockerInspectExit: 1,
			dockerInspectErr:  "ERROR: not found",
			wantPublishImage:  "true",
			wantUploadAssets:  "true",
			wantUploaded:      allAssets,
		},
		{
			name:              "draft release with existing GHCR tag and all assets is refused",
			tag:               "v0.5.0",
			isDraft:           true,
			existingAssets:    matchingAssetMap(allAssets),
			dockerInspectExit: 0,
			wantGuardErr:      true,
		},
		{
			name:              "transient registry error fails closed",
			tag:               "v0.5.0",
			isDraft:           false,
			dockerInspectExit: 1,
			dockerInspectErr:  "ERROR: unexpected status 503 Service Unavailable",
			wantGuardErr:      true,
		},
		{
			name:              "missing GitHub release fails closed",
			tag:               "v0.5.0",
			ghViewExit:        1,
			ghViewErr:         "release not found",
			dockerInspectExit: 1,
			dockerInspectErr:  "ERROR: not found",
			wantGuardErr:      true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tmp := t.TempDir()
			distDir := filepath.Join(tmp, "dist")
			if err := os.MkdirAll(distDir, 0o755); err != nil {
				t.Fatalf("mkdir dist: %v", err)
			}
			for name, body := range matchingAssetMap(allAssets) {
				if err := os.WriteFile(filepath.Join(distDir, name), []byte(body), 0o600); err != nil {
					t.Fatalf("write dist/%s: %v", name, err)
				}
			}

			releaseDir := filepath.Join(tmp, "release-assets")
			if err := os.MkdirAll(releaseDir, 0o755); err != nil {
				t.Fatalf("mkdir release-assets: %v", err)
			}
			type ghAsset struct {
				Name string `json:"name"`
			}
			assetsJSON := make([]ghAsset, 0, len(tc.existingAssets))
			for name, body := range tc.existingAssets {
				if err := os.WriteFile(filepath.Join(releaseDir, name), []byte(body), 0o600); err != nil {
					t.Fatalf("write existing asset %s: %v", name, err)
				}
				assetsJSON = append(assetsJSON, ghAsset{Name: name})
			}
			viewPayload, err := json.Marshal(struct {
				IsDraft bool      `json:"isDraft"`
				Assets  []ghAsset `json:"assets"`
			}{
				IsDraft: tc.isDraft,
				Assets:  assetsJSON,
			})
			if err != nil {
				t.Fatalf("marshal view payload: %v", err)
			}

			fakeBin := filepath.Join(tmp, "bin")
			if err := os.MkdirAll(fakeBin, 0o755); err != nil {
				t.Fatalf("mkdir fake bin: %v", err)
			}
			uploadedLog := filepath.Join(tmp, "uploaded.log")
			writeFakePublishTools(t, fakeBin)

			ghOutput := filepath.Join(tmp, "github_output")
			if err := os.WriteFile(ghOutput, nil, 0o600); err != nil {
				t.Fatalf("touch github_output: %v", err)
			}
			runnerTemp := filepath.Join(tmp, "runner_temp")
			if err := os.MkdirAll(runnerTemp, 0o755); err != nil {
				t.Fatalf("mkdir runner_temp: %v", err)
			}

			baseEnv := append(os.Environ(),
				"PATH="+fakeBin+string(os.PathListSeparator)+os.Getenv("PATH"),
				"GITHUB_OUTPUT="+ghOutput,
				"RUNNER_TEMP="+runnerTemp,
				"GH_TOKEN=example-test-token",
				"REPO=rknightion/openbao-plugin-secrets-cloudflare",
				"IMAGE=ghcr.io/rknightion/openbao-plugin-secrets-cloudflare",
				"RELEASE_TAG="+tc.tag,
				"FAKE_RELEASE_ASSETS_DIR="+releaseDir,
				"FAKE_UPLOADED_LOG="+uploadedLog,
				"FAKE_GH_VIEW_EXIT="+itoa(tc.ghViewExit),
				"FAKE_GH_VIEW_JSON="+string(viewPayload),
				"FAKE_GH_VIEW_STDERR="+tc.ghViewErr,
				"FAKE_DOCKER_INSPECT_EXIT="+itoa(tc.dockerInspectExit),
				"FAKE_DOCKER_INSPECT_STDERR="+tc.dockerInspectErr,
			)

			guardCmd := exec.CommandContext(t.Context(), "bash", "-c", guardStep.run)
			guardCmd.Dir = tmp
			guardCmd.Env = baseEnv
			guardOut, err := guardCmd.CombinedOutput()
			if tc.wantGuardErr {
				if err == nil {
					t.Fatalf("expected guard step to fail, but it succeeded; output:\n%s", guardOut)
				}
				return
			}
			if err != nil {
				t.Fatalf("guard step failed unexpectedly: %v\noutput:\n%s", err, guardOut)
			}

			outputs := parseGitHubOutput(t, ghOutput)
			if outputs["publish_image"] != tc.wantPublishImage {
				t.Fatalf("publish_image = %q, want %q (output:\n%s)", outputs["publish_image"], tc.wantPublishImage, guardOut)
			}
			if outputs["upload_assets"] != tc.wantUploadAssets {
				t.Fatalf("upload_assets = %q, want %q (output:\n%s)", outputs["upload_assets"], tc.wantUploadAssets, guardOut)
			}

			if outputs["upload_assets"] == "true" {
				uploadCmd := exec.CommandContext(t.Context(), "bash", "-c", uploadStep.run)
				uploadCmd.Dir = tmp
				uploadCmd.Env = append(baseEnv, "MISSING_ASSETS="+outputs["missing_assets"])
				uploadOut, err := uploadCmd.CombinedOutput()
				if err != nil {
					t.Fatalf("upload step failed: %v\noutput:\n%s", err, uploadOut)
				}
				rawUploaded, err := os.ReadFile(uploadedLog)
				if err != nil {
					t.Fatalf("read uploaded log: %v", err)
				}
				gotUploaded := strings.Fields(string(rawUploaded))
				if strings.Join(gotUploaded, ",") != strings.Join(tc.wantUploaded, ",") {
					t.Fatalf("uploaded assets = %v, want %v", gotUploaded, tc.wantUploaded)
				}
			}
		})
	}
}

func TestPublishWorkflowBuildTagAndCommitCheck(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile(filepath.Join(".github", "workflows", "publish.yml"))
	if err != nil {
		t.Fatalf("read publish.yml: %v", err)
	}
	steps := parseWorkflowJobSteps(t, string(raw), "build")
	if len(steps) == 0 {
		t.Fatal("publish.yml has no steps in build job")
	}

	tagIdx, tagStep, ok := findPublishStep(steps, "Resolve tag")
	if !ok {
		t.Fatal("build job missing 'Resolve tag' step")
	}
	if tagStep.id != "tag" {
		t.Fatalf("Resolve tag step id = %q, want %q", tagStep.id, "tag")
	}

	checkoutIdx := -1
	var checkoutStep publishWorkflowStep
	for i, s := range steps {
		if strings.HasPrefix(s.uses, "actions/checkout@") {
			checkoutIdx = i
			checkoutStep = s
			break
		}
	}
	if checkoutIdx <= tagIdx {
		t.Fatalf("checkout step (index %d) must run after Resolve tag (index %d)", checkoutIdx, tagIdx)
	}
	const wantRef = "refs/tags/${{ steps.tag.outputs.tag }}"
	if checkoutStep.with["ref"] != wantRef {
		t.Fatalf("build checkout ref = %q, want %q", checkoutStep.with["ref"], wantRef)
	}
	if checkoutStep.with["persist-credentials"] != "false" {
		t.Fatalf("build checkout persist-credentials = %q, want %q", checkoutStep.with["persist-credentials"], "false")
	}

	metaIdx, metaStep, ok := findPublishStep(steps, "Resolve build metadata")
	if !ok {
		t.Fatal("build job missing 'Resolve build metadata' step")
	}
	if metaStep.id != "meta" {
		t.Fatalf("Resolve build metadata step id = %q, want %q", metaStep.id, "meta")
	}
	buildIdx, _, ok := findPublishStep(steps, "Build binaries")
	if !ok {
		t.Fatal("build job missing 'Build binaries' step")
	}
	if metaIdx <= checkoutIdx || metaIdx >= buildIdx {
		t.Fatalf("Resolve build metadata (index %d) must run after checkout (%d) and before Build binaries (%d)", metaIdx, checkoutIdx, buildIdx)
	}
	if metaStep.env["EVENT_NAME"] != "${{ github.event_name }}" {
		t.Fatalf("Resolve build metadata EVENT_NAME = %q, want %q", metaStep.env["EVENT_NAME"], "${{ github.event_name }}")
	}
	if metaStep.env["EVENT_SHA"] != "${{ github.sha }}" {
		t.Fatalf("Resolve build metadata EVENT_SHA = %q, want %q", metaStep.env["EVENT_SHA"], "${{ github.sha }}")
	}

	t.Run("tag validation", func(t *testing.T) {
		t.Parallel()

		tagCases := []struct {
			name    string
			tag     string
			wantErr bool
		}{
			{name: "stable semver", tag: "v0.5.0"},
			{name: "multi-digit stable semver", tag: "v12.34.56"},
			{name: "release candidate", tag: "v0.5.0-rc.1"},
			{name: "multi-digit release candidate", tag: "v0.1.7-rc.12"},
			{name: "empty tag", tag: "", wantErr: true},
			{name: "missing v prefix", tag: "0.5.0", wantErr: true},
			{name: "trailing newline", tag: "v0.5.0\n", wantErr: true},
			{name: "embedded newline", tag: "v0.5.0\nv0.5.1", wantErr: true},
			{name: "carriage return", tag: "v0.5.0\r", wantErr: true},
			{name: "arbitrary prerelease suffix", tag: "v0.5.0-alpha.1", wantErr: true},
			{name: "dot traversal suffix", tag: "v0.5.0..", wantErr: true},
			{name: "qualified ref input", tag: "refs/tags/v0.5.0", wantErr: true},
			{name: "incomplete rc suffix", tag: "v0.5.0-rc.", wantErr: true},
			{name: "extra rc segment", tag: "v0.5.0-rc.1.2", wantErr: true},
		}

		for _, tc := range tagCases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()

				tmp := t.TempDir()
				ghOutput := filepath.Join(tmp, "github_output")
				if err := os.WriteFile(ghOutput, nil, 0o600); err != nil {
					t.Fatalf("touch github_output: %v", err)
				}
				cmd := exec.CommandContext(t.Context(), "bash", "-c", tagStep.run)
				cmd.Dir = tmp
				cmd.Env = append(os.Environ(),
					"GITHUB_OUTPUT="+ghOutput,
					"RELEASE_TAG="+tc.tag,
				)
				out, err := cmd.CombinedOutput()
				if tc.wantErr {
					if err == nil {
						t.Fatalf("expected Resolve tag to reject %q, but it succeeded:\n%s", tc.tag, out)
					}
					return
				}
				if err != nil {
					t.Fatalf("Resolve tag rejected valid tag %q: %v\n%s", tc.tag, err, out)
				}
				got := parseGitHubOutput(t, ghOutput)
				if got["tag"] != tc.tag {
					t.Fatalf("tag output = %q, want %q", got["tag"], tc.tag)
				}
			})
		}
	})

	t.Run("release commit check", func(t *testing.T) {
		t.Parallel()

		repoDir := t.TempDir()
		runGit := func(args ...string) string {
			t.Helper()
			fullArgs := append([]string{
				"-c", "commit.gpgsign=false",
				"-c", "tag.gpgsign=false",
				"-c", "user.name=Test",
				"-c", "user.email=test@example.com",
			}, args...)
			cmd := exec.CommandContext(t.Context(), "git", fullArgs...)
			cmd.Dir = repoDir
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("git %v failed: %v\n%s", args, err, out)
			}
			return strings.TrimSpace(string(out))
		}

		runGit("init")
		if err := os.WriteFile(filepath.Join(repoDir, "file.txt"), []byte("one\n"), 0o600); err != nil {
			t.Fatalf("write file: %v", err)
		}
		runGit("add", "file.txt")
		runGit("commit", "-m", "first")
		commitA := runGit("rev-parse", "HEAD")

		if err := os.WriteFile(filepath.Join(repoDir, "file.txt"), []byte("two\n"), 0o600); err != nil {
			t.Fatalf("write file: %v", err)
		}
		runGit("add", "file.txt")
		runGit("commit", "-m", "second")
		commitB := runGit("rev-parse", "HEAD")

		runGit("checkout", "--detach", commitA)

		commitCases := []struct {
			name        string
			eventName   string
			eventSHA    string
			releaseTag  string
			wantErr     bool
			wantVersion string
		}{
			{
				name:        "release event matching HEAD succeeds",
				eventName:   "release",
				eventSHA:    commitA,
				releaseTag:  "v0.5.0",
				wantVersion: "0.5.0",
			},
			{
				name:       "release event with differing SHA fails",
				eventName:  "release",
				eventSHA:   commitB,
				releaseTag: "v0.5.0",
				wantErr:    true,
			},
			{
				name:       "release event with empty SHA fails",
				eventName:  "release",
				eventSHA:   "",
				releaseTag: "v0.5.0",
				wantErr:    true,
			},
			{
				name:        "workflow_dispatch allows differing event SHA",
				eventName:   "workflow_dispatch",
				eventSHA:    commitB,
				releaseTag:  "v0.5.0",
				wantVersion: "0.5.0",
			},
			{
				name:        "workflow_run caller allows differing event SHA for RC tag",
				eventName:   "workflow_run",
				eventSHA:    commitB,
				releaseTag:  "v0.5.0-rc.1",
				wantVersion: "0.5.0-rc.1",
			},
		}

		for _, tc := range commitCases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()

				ghOutput := filepath.Join(t.TempDir(), "github_output")
				if err := os.WriteFile(ghOutput, nil, 0o600); err != nil {
					t.Fatalf("touch github_output: %v", err)
				}
				cmd := exec.CommandContext(t.Context(), "bash", "-c", metaStep.run)
				cmd.Dir = repoDir
				cmd.Env = append(os.Environ(),
					"GITHUB_OUTPUT="+ghOutput,
					"RELEASE_TAG="+tc.releaseTag,
					"EVENT_NAME="+tc.eventName,
					"EVENT_SHA="+tc.eventSHA,
				)
				out, err := cmd.CombinedOutput()
				if tc.wantErr {
					if err == nil {
						t.Fatalf("expected Resolve build metadata to fail, but it succeeded:\n%s", out)
					}
					got := parseGitHubOutput(t, ghOutput)
					if len(got) != 0 {
						t.Fatalf("expected empty GITHUB_OUTPUT on failure, got %v", got)
					}
					return
				}
				if err != nil {
					t.Fatalf("Resolve build metadata failed unexpectedly: %v\n%s", err, out)
				}
				got := parseGitHubOutput(t, ghOutput)
				if got["commit"] != commitA {
					t.Fatalf("commit output = %q, want %q", got["commit"], commitA)
				}
				if got["version"] != tc.wantVersion {
					t.Fatalf("version output = %q, want %q", got["version"], tc.wantVersion)
				}
			})
		}
	})
}

func matchingAssetMap(names []string) map[string]string {
	m := make(map[string]string, len(names))
	for _, name := range names {
		m[name] = "synthetic-content-for-" + name + "\n"
	}
	return m
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	return "1"
}

func parseGitHubOutput(t *testing.T, path string) map[string]string {
	t.Helper()

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read github output: %v", err)
	}
	out := make(map[string]string)
	for line := range strings.SplitSeq(string(raw), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			out[k] = v
		}
	}
	return out
}

func writeFakePublishTools(t *testing.T, dir string) {
	t.Helper()

	ghScript := `#!/usr/bin/env bash
set -euo pipefail
sub1="${1:-}"
sub2="${2:-}"
shift 2 || true
if [ "$sub1" != "release" ]; then
  echo "unexpected gh command: $sub1 $sub2" >&2
  exit 2
fi
case "$sub2" in
  view)
    if [ "${FAKE_GH_VIEW_EXIT:-0}" -ne 0 ]; then
      printf '%s\n' "${FAKE_GH_VIEW_STDERR:-}" >&2
      exit "${FAKE_GH_VIEW_EXIT}"
    fi
    printf '%s\n' "${FAKE_GH_VIEW_JSON}"
    ;;
  download)
    pattern=""
    output=""
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --pattern) pattern="$2"; shift 2 ;;
        --output) output="$2"; shift 2 ;;
        --repo) shift 2 ;;
        *) shift ;;
      esac
    done
    cp "${FAKE_RELEASE_ASSETS_DIR}/${pattern}" "$output"
    ;;
  upload)
    shift # tag
    files=()
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --clobber)
          echo "refused --clobber in test fake" >&2
          exit 99
          ;;
        --repo) shift 2 ;;
        *) files+=("$1"); shift ;;
      esac
    done
    for f in "${files[@]}"; do
      base="$(basename "$f")"
      if [ -e "${FAKE_RELEASE_ASSETS_DIR}/${base}" ]; then
        echo "asset ${base} already exists" >&2
        exit 98
      fi
      cp "$f" "${FAKE_RELEASE_ASSETS_DIR}/${base}"
      printf '%s\n' "$base" >> "${FAKE_UPLOADED_LOG}"
    done
    ;;
  *)
    echo "unexpected gh release subcommand: $sub2" >&2
    exit 2
    ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "gh"), []byte(ghScript), 0o755); err != nil {
		t.Fatalf("write fake gh: %v", err)
	}

	dockerScript := `#!/usr/bin/env bash
set -euo pipefail
if [ "${1:-}" = "buildx" ] && [ "${2:-}" = "imagetools" ] && [ "${3:-}" = "inspect" ]; then
  if [ "${FAKE_DOCKER_INSPECT_EXIT:-0}" -ne 0 ]; then
    printf '%s\n' "${FAKE_DOCKER_INSPECT_STDERR:-}" >&2
    exit "${FAKE_DOCKER_INSPECT_EXIT}"
  fi
  printf '{}\n'
  exit 0
fi
echo "unexpected docker command: $*" >&2
exit 2
`
	if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(dockerScript), 0o755); err != nil {
		t.Fatalf("write fake docker: %v", err)
	}
}
