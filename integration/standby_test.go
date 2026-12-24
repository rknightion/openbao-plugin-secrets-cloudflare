//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openbao/openbao/api/v2"
)

const (
	activeNodeID  = "node-1"
	standbyNodeID = "node-2"
)

// startRaftNode starts an OpenBao server configured with integrated Raft
// storage and returns an unauthenticated API client and its HTTP base URL.
// When retryJoinAddr is non-empty the node automatically joins that cluster.
func startRaftNode(t *testing.T, baoBin, pluginDir, nodeID, retryJoinAddr string) (*api.Client, string) {
	t.Helper()

	apiAddr := freeAddr(t)
	clusterAddr := freeAddr(t)
	raftDir := t.TempDir()
	logFile, err := os.Create(filepath.Join(t.TempDir(), nodeID+".log"))
	fatalIf(t, err, "create log file")

	var retryJoinBlock string
	if retryJoinAddr != "" {
		retryJoinBlock = fmt.Sprintf(`
  retry_join {
    leader_api_addr = %q
  }
`, retryJoinAddr)
	}

	cfg := fmt.Sprintf(`plugin_directory = %q
enable_response_header_raft_node_id = true
api_addr = "http://%s"
cluster_addr = "https://%s"

listener "tcp" {
  address         = %q
  cluster_address = %q
  tls_disable     = true
}

storage "raft" {
  path    = %q
  node_id = %q
%s}
`, pluginDir, apiAddr, clusterAddr, apiAddr, clusterAddr, raftDir, nodeID, retryJoinBlock)

	cfgPath := filepath.Join(t.TempDir(), nodeID+".hcl")
	fatalIf(t, os.WriteFile(cfgPath, []byte(cfg), 0o600), "write config")

	cmd := exec.Command(baoBin, "server", "-config="+cfgPath, "-log-level=debug")
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.Env = append(os.Environ(), "BAO_DISABLE_MLOCK=true", "SKIP_SETCAP=true")
	fatalIf(t, cmd.Start(), "start "+nodeID)

	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		_ = logFile.Close()
		if t.Failed() {
			logs, _ := os.ReadFile(logFile.Name())
			t.Logf("%s logs:\n%s", nodeID, logs)
		}
	})

	conf := api.DefaultConfig()
	conf.Address = "http://" + apiAddr
	conf.MaxRetries = 0
	client, err := api.NewClient(conf)
	fatalIf(t, err, "new api client")

	deadline := time.Now().Add(30 * time.Second)
	for {
		if _, err := client.Sys().Health(); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s did not respond to health check", nodeID)
		}
		time.Sleep(100 * time.Millisecond)
	}

	return client, conf.Address
}

func waitForHealth(t *testing.T, ctx context.Context, client *api.Client, name string, wantStandby bool) {
	t.Helper()

	deadline := time.Now().Add(30 * time.Second)
	for {
		h, err := client.Sys().HealthWithContext(ctx)
		if err == nil && h.Initialized && !h.Sealed && h.Standby == wantStandby {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s did not reach standby=%v (last health=%+v, err=%v)", name, wantStandby, h, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func doRawSecret(t *testing.T, ctx context.Context, client *api.Client, method, path string) (*api.Secret, http.Header) {
	t.Helper()

	req := client.NewRequest(method, path)
	raw, err := client.RawRequestWithContext(ctx, req) //nolint:staticcheck
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = raw.Body.Close() }()

	if raw.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(raw.Body)
		t.Fatalf("%s %s returned status %d: %s", method, path, raw.StatusCode, body)
	}

	sec, err := api.ParseSecret(raw.Body)
	fatalIf(t, err, fmt.Sprintf("parse response for %s %s", method, path))

	return sec, raw.Header.Clone()
}

func TestStandbyCredsForwarding(t *testing.T) {
	baoBin := os.Getenv("BAO_BIN")
	if baoBin == "" {
		t.Skip("BAO_BIN not set; skipping OpenBao integration tests")
	}

	ctx := context.Background()
	fake := newFakeCloudflare(t)
	pluginDir, sha := buildPlugin(t)

	active, activeURL := startRaftNode(t, baoBin, pluginDir, activeNodeID, "")

	initResp, err := active.Sys().InitWithContext(ctx, &api.InitRequest{
		SecretShares:    1,
		SecretThreshold: 1,
	})
	fatalIf(t, err, "init active")
	active.SetToken(initResp.RootToken)

	_, err = active.Sys().UnsealWithContext(ctx, initResp.KeysB64[0])
	fatalIf(t, err, "unseal active")
	waitForHealth(t, ctx, active, activeNodeID, false)

	standby, _ := startRaftNode(t, baoBin, pluginDir, standbyNodeID, activeURL)
	standby.SetToken(initResp.RootToken)

	deadline := time.Now().Add(30 * time.Second)
	for {
		if _, err := standby.Sys().UnsealWithContext(ctx, initResp.KeysB64[0]); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("standby unseal timed out")
		}
		time.Sleep(100 * time.Millisecond)
	}
	waitForHealth(t, ctx, standby, standbyNodeID, true)

	_, err = active.Logical().WriteWithContext(ctx, "sys/plugins/catalog/secret/"+pluginName, map[string]any{
		"type":    "secret",
		"command": pluginName,
		"sha256":  sha,
		"version": pluginVersion,
		"env": []string{
			"CLOUDFLARE_API_BASE_URL=" + fake.URL,
			"CLOUDFLARE_OAUTH_BASE_URL=" + fake.URL,
		},
	})
	fatalIf(t, err, "register plugin")

	fatalIf(t, active.Sys().MountWithContext(ctx, "cloudflare", &api.MountInput{
		Type:   pluginName,
		Config: api.MountConfigInput{PluginVersion: pluginVersion},
	}), "mount")

	_, err = active.Logical().WriteWithContext(ctx, "cloudflare/config", map[string]any{
		"cloudflare_account_id": accountID,
		"cloudflare_api_token":  fake.liveParent(),
		"ttl":                   "10m",
		"max_ttl":               "2h",
	})
	fatalIf(t, err, "config write")

	_, err = active.Logical().WriteWithContext(ctx, "cloudflare/role/dns", map[string]any{
		"policies": fmt.Sprintf(
			`[{"permission_groups":[{"id":%q}],"resources":{"com.cloudflare.api.account.%s":"*"}}]`,
			pgDNSReadID, accountID),
		"ttl": "5m",
	})
	fatalIf(t, err, "role write")

	// Wait for the role write to replicate to the standby and prove the standby
	// serves non-forwarded reads locally rather than proxying every request.
	t.Run("standby serves reads locally", func(t *testing.T) {
		h, err := standby.Sys().HealthWithContext(ctx)
		fatalIf(t, err, "standby health")
		if !h.Initialized || h.Sealed || !h.Standby {
			t.Fatalf("expected unsealed standby health, got %+v", h)
		}
		leader, err := standby.Sys().LeaderWithContext(ctx)
		fatalIf(t, err, "standby leader")
		if !leader.HAEnabled || leader.IsSelf {
			t.Fatalf("expected HA standby not reporting IsSelf=true, got %+v", leader)
		}

		var (
			roleSec     *api.Secret
			roleHeaders http.Header
		)
		waitUntil := time.Now().Add(15 * time.Second)
		for {
			req := standby.NewRequest(http.MethodGet, "/v1/cloudflare/role/dns")
			raw, reqErr := standby.RawRequestWithContext(ctx, req) //nolint:staticcheck
			if reqErr == nil {
				if raw.StatusCode == http.StatusOK {
					roleHeaders = raw.Header.Clone()
					roleSec, reqErr = api.ParseSecret(raw.Body)
					_ = raw.Body.Close()
					if reqErr == nil && roleSec != nil {
						break
					}
				} else {
					_ = raw.Body.Close()
				}
			}
			if time.Now().After(waitUntil) {
				t.Fatalf("role read on standby did not succeed: %v", reqErr)
			}
			time.Sleep(100 * time.Millisecond)
		}

		if got := roleHeaders.Get("X-Vault-Raft-Node-Id"); got != standbyNodeID {
			t.Fatalf("role read X-Vault-Raft-Node-Id = %q, want %q (standby should serve reads locally)", got, standbyNodeID)
		}
		if ttl, ok := roleSec.Data["ttl"].(json.Number); !ok || ttl.String() != "300" {
			t.Fatalf("unexpected role ttl on standby: %v (%T)", roleSec.Data["ttl"], roleSec.Data["ttl"])
		}
	})

	assertMintedAndRevocable := func(t *testing.T, method string, expectedCount int) {
		t.Helper()

		sec, headers := doRawSecret(t, ctx, standby, method, "/v1/cloudflare/creds/dns")
		if got := headers.Get("X-Vault-Raft-Node-Id"); got != activeNodeID {
			t.Fatalf("%s creds/dns X-Vault-Raft-Node-Id = %q, want %q (expected forwarding to active)",
				method, got, activeNodeID)
		}
		if sec.LeaseID == "" || !sec.Renewable || !strings.HasPrefix(sec.LeaseID, "cloudflare/creds/dns/") {
			t.Fatalf("%s creds/dns returned invalid lease: %+v", method, sec)
		}
		tokenID, _ := sec.Data["token_id"].(string)
		tokenVal, _ := sec.Data["token"].(string)
		if tokenID == "" || tokenVal == "" {
			t.Fatalf("%s creds/dns missing token fields: %v", method, sec.Data)
		}
		if got := fake.activeCount(); got != expectedCount {
			t.Fatalf("after %s creds/dns, fake activeCount() = %d, want %d", method, got, expectedCount)
		}
		if !fake.isActive(tokenID) {
			t.Fatalf("minted token %s is not active in fake Cloudflare", tokenID)
		}

		fatalIf(t, active.Sys().RevokeWithContext(ctx, sec.LeaseID), "revoke lease")
		if fake.isActive(tokenID) {
			t.Fatalf("token %s still active in fake Cloudflare after lease revoke", tokenID)
		}
		if got := fake.activeCount(); got != expectedCount-1 {
			t.Fatalf("after revoke, fake activeCount() = %d, want %d", got, expectedCount-1)
		}
	}

	t.Run("read creds/dns forwards to active and mints a revocable lease", func(t *testing.T) {
		assertMintedAndRevocable(t, http.MethodGet, 1)
	})

	t.Run("update creds/dns forwards to active and mints a revocable lease", func(t *testing.T) {
		assertMintedAndRevocable(t, http.MethodPost, 1)
	})
}
