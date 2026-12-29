package cloudflaresecrets

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/prometheus/client_golang/prometheus"
)

// TestRotateRootAccount verifies config/rotate-root discovers the parent
// token's ID via verify, rolls its value, persists the new value, and never
// returns the plaintext. [H5]
func TestRotateRootAccount(t *testing.T) {
	const (
		oldValue = "v1.0-OLD-PARENT-VALUE"
		newValue = "v1.0-NEW-ROLLED-VALUE"
		tokID    = "abcdef0123456789abcdef0123456789"
	)
	var verifyCalls, rollCalls int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/tokens/verify"):
			atomic.AddInt32(&verifyCalls, 1)
			// The verify call must authenticate with the current parent token.
			if got := r.Header.Get("Authorization"); got != "Bearer "+oldValue {
				t.Errorf("verify used %q, want bearer old value", got)
			}
			writeEnvelope(w, http.StatusOK,
				`{"success":true,"result":{"id":"`+tokID+`","status":"active"}}`)
		case r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/tokens/"+tokID+"/value"):
			atomic.AddInt32(&rollCalls, 1)
			writeEnvelope(w, http.StatusOK, `{"success":true,"result":"`+newValue+`"}`)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			writeEnvelope(w, http.StatusNotFound, `{"success":false,"errors":[{"code":1,"message":"no"}]}`)
		}
	}))
	defer srv.Close()

	b, storage := newTestBackendWithAPI(t, srv.URL)
	ctx := context.Background()

	if _, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "config",
		Storage:   storage,
		Data: map[string]interface{}{
			"cloudflare_account_id": testAccountID,
			"cloudflare_api_token":  oldValue,
		},
	}); err != nil {
		t.Fatalf("config write: %v", err)
	}

	resp, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "config/rotate-root",
		Storage:   storage,
		Data:      map[string]interface{}{"token_type": tokenTypeAccount},
	})
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("rotate-root: err=%v resp=%v", err, resp)
	}
	if resp.Data["token_id"] != tokID || resp.Data["rotated"] != true {
		t.Fatalf("unexpected response data: %#v", resp.Data)
	}
	// The plaintext new value must never be returned.
	for k, v := range resp.Data {
		if s, ok := v.(string); ok && strings.Contains(s, newValue) {
			t.Fatalf("response field %q leaked the new token value", k)
		}
	}
	if atomic.LoadInt32(&verifyCalls) != 1 || atomic.LoadInt32(&rollCalls) != 1 {
		t.Fatalf("expected 1 verify + 1 roll, got %d verify %d roll", verifyCalls, rollCalls)
	}

	// The rolled value must be persisted so future operations use it.
	cfg, err := getConfig(ctx, storage)
	if err != nil {
		t.Fatalf("getConfig: %v", err)
	}
	if cfg.APIToken != newValue {
		t.Fatalf("config still holds the old token value after rotation")
	}
}

// TestRotateRootUnconfiguredContext rejects rotating a context that has no
// configured credential.
func TestRotateRootUnconfiguredContext(t *testing.T) {
	b, storage := newTestBackendWithAPI(t, "http://127.0.0.1:0")
	ctx := context.Background()

	// Configure only the account context.
	if _, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.CreateOperation,
		Path:      "config",
		Storage:   storage,
		Data: map[string]interface{}{
			"cloudflare_account_id": testAccountID,
			"cloudflare_api_token":  "v",
		},
	}); err != nil {
		t.Fatalf("config write: %v", err)
	}

	resp, err := b.HandleRequest(ctx, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "config/rotate-root",
		Storage:   storage,
		Data:      map[string]interface{}{"token_type": tokenTypeUser},
	})
	if err != nil {
		t.Fatalf("unexpected hard error: %v", err)
	}
	if resp == nil || !resp.IsError() {
		t.Fatalf("expected error rotating an unconfigured user context, got %v", resp)
	}
}

// failingStorage wraps a logical.Storage and fails Put for keys with a given
// prefix, to exercise rotation's storage-failure windows.
type failingStorage struct {
	logical.Storage
	failPutPrefix string
}

func (f *failingStorage) Put(ctx context.Context, entry *logical.StorageEntry) error {
	if strings.HasPrefix(entry.Key, f.failPutPrefix) {
		return errInjectedPut
	}
	return f.Storage.Put(ctx, entry)
}

var errInjectedPut = errors.New("storage put failed (injected)")

// syncBuffer is a concurrency-safe buffer for capturing backend logs under -race.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// contextAwareStorage wraps a logical.Storage and honours ctx cancellation on
// every operation (unlike logical.InmemStorage), matching real OpenBao storage
// backends. It also records whether config persistence and WAL deletion ran on
// a context carrying a deadline.
type contextAwareStorage struct {
	logical.Storage

	mu                   sync.Mutex
	onPutWAL             func()
	putConfigHasDeadline bool
	putConfigDeadline    time.Time
	deleteWALHasDeadline bool
	deleteWALDeadline    time.Time
}

func (s *contextAwareStorage) List(ctx context.Context, prefix string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.Storage.List(ctx, prefix)
}

func (s *contextAwareStorage) Get(ctx context.Context, key string) (*logical.StorageEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.Storage.Get(ctx, key)
}

func (s *contextAwareStorage) Put(ctx context.Context, entry *logical.StorageEntry) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if entry.Key == configStoragePath {
		deadline, ok := ctx.Deadline()
		s.mu.Lock()
		s.putConfigHasDeadline = ok
		s.putConfigDeadline = deadline
		s.mu.Unlock()
	}
	if err := s.Storage.Put(ctx, entry); err != nil {
		return err
	}
	if strings.HasPrefix(entry.Key, "wal/") {
		s.mu.Lock()
		cb := s.onPutWAL
		s.mu.Unlock()
		if cb != nil {
			cb()
		}
	}
	return nil
}

func (s *contextAwareStorage) Delete(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if strings.HasPrefix(key, "wal/") {
		deadline, ok := ctx.Deadline()
		s.mu.Lock()
		s.deleteWALHasDeadline = ok
		s.deleteWALDeadline = deadline
		s.mu.Unlock()
	}
	return s.Storage.Delete(ctx, key)
}

// rotateFakeCF is a stateful fake for the rotation endpoints: verify answers
// with the token ID matching the presented bearer value, roll flips the live
// value, and every call is counted.
type rotateFakeCF struct {
	t                      *testing.T
	tokID                  string
	mu                     sync.Mutex
	liveValue              string
	truncateRollResponse   bool
	onVerify               func()
	onRoll                 func()
	verifyCalls, rollCalls int
}

func (f *rotateFakeCF) getLiveValue() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.liveValue
}

func (f *rotateFakeCF) getRollCalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.rollCalls
}

func (f *rotateFakeCF) handler(w http.ResponseWriter, r *http.Request) {
	bearer := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	switch {
	case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/tokens/verify"):
		f.mu.Lock()
		f.verifyCalls++
		valid := bearer == f.liveValue
		tokID := f.tokID
		onVerify := f.onVerify
		f.mu.Unlock()

		if onVerify != nil {
			onVerify()
		}
		if !valid {
			writeEnvelope(w, http.StatusUnauthorized, `{"success":false,"errors":[{"code":10000,"message":"invalid token"}]}`)
			return
		}
		writeEnvelope(w, http.StatusOK, `{"success":true,"result":{"id":"`+tokID+`","status":"active"}}`)
	case r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/tokens/"+f.tokID+"/value"):
		f.mu.Lock()
		f.rollCalls++
		valid := bearer == f.liveValue
		var rolledValue string
		var truncate bool
		var onRoll func()
		if valid {
			f.liveValue = f.liveValue + "-rolled"
			rolledValue = f.liveValue
			truncate = f.truncateRollResponse
			onRoll = f.onRoll
		}
		f.mu.Unlock()

		if !valid {
			writeEnvelope(w, http.StatusUnauthorized, `{"success":false,"errors":[{"code":10000,"message":"invalid token"}]}`)
			return
		}
		if onRoll != nil {
			onRoll()
		}
		if truncate {
			writeEnvelope(w, http.StatusOK, `{"success":true,"result":`)
			return
		}
		writeEnvelope(w, http.StatusOK, `{"success":true,"result":"`+rolledValue+`"}`)
	default:
		f.t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		writeEnvelope(w, http.StatusNotFound, `{"success":false,"errors":[{"code":1,"message":"no"}]}`)
	}
}

func newRotateEnv(t *testing.T, oldValue, tokID string) (*rotateFakeCF, logical.Backend, logical.Storage) {
	t.Helper()
	fake, b, storage, _ := newRotateEnvWithLogs(t, oldValue, tokID)
	return fake, b, storage
}

func newRotateEnvWithLogs(t *testing.T, oldValue, tokID string) (*rotateFakeCF, logical.Backend, logical.Storage, *syncBuffer) {
	t.Helper()

	fake := &rotateFakeCF{t: t, tokID: tokID, liveValue: oldValue}
	srv := httptest.NewServer(http.HandlerFunc(fake.handler))
	t.Cleanup(srv.Close)

	logBuf := &syncBuffer{}
	storage := &logical.InmemStorage{}
	conf := logical.TestBackendConfig()
	conf.StorageView = storage
	conf.Logger = hclog.New(&hclog.LoggerOptions{
		Name:   "rotate-root-test",
		Output: logBuf,
		Level:  hclog.Trace,
	})
	b := newBackend(newPluginMetrics(prometheus.NewRegistry()))
	b.apiBaseURL = srv.URL
	if err := b.Setup(context.Background(), conf); err != nil {
		t.Fatalf("setup: %v", err)
	}

	mustWrite(t, context.Background(), b, storage, "config", map[string]interface{}{
		"cloudflare_account_id": testAccountID,
		"cloudflare_api_token":  oldValue,
	})
	return fake, b, storage, logBuf
}

func rotate(ctx context.Context, b logical.Backend, s logical.Storage) (*logical.Response, error) {
	return b.HandleRequest(ctx, &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "config/rotate-root",
		Storage:   s,
		Data:      map[string]interface{}{"token_type": tokenTypeAccount},
	})
}

// TestRotateRootWALPreflight: if storage cannot even record the WAL, the
// rotation aborts BEFORE the Cloudflare-side roll, so nothing is invalidated.
func TestRotateRootWALPreflight(t *testing.T) {
	const tokID = "abcdef0123456789abcdef0123456789"
	fake, b, storage := newRotateEnv(t, "OLD", tokID)
	ctx := context.Background()

	_, err := rotate(ctx, b, &failingStorage{Storage: storage, failPutPrefix: "wal/"})
	if err == nil || !strings.Contains(err.Error(), "nothing was invalidated") {
		t.Fatalf("expected preflight abort, got %v", err)
	}
	if fake.rollCalls != 0 {
		t.Fatalf("token was rolled despite the preflight failure")
	}
	if cfg, _ := getConfig(ctx, storage); cfg.APIToken != "OLD" {
		t.Fatalf("config changed on an aborted rotation")
	}
}

func TestRotateRootRollErrors(t *testing.T) {
	const (
		oldValue = "synthetic-parent"
		tokID    = "abcdef0123456789abcdef0123456789"
		refusal  = `{"success":false,"errors":[{"code":7003,"message":"synthetic upstream text"}]}`
	)
	for _, tc := range []struct {
		name       string
		upstream   int
		body       string
		retryAfter string
		wantStatus int
	}{
		{"bad_request", http.StatusBadRequest, refusal, "", http.StatusBadGateway},
		{"unauthorized", http.StatusUnauthorized, refusal, "", http.StatusBadGateway},
		{"forbidden", http.StatusForbidden, refusal, "", http.StatusBadGateway},
		{"not_found", http.StatusNotFound, refusal, "", http.StatusBadGateway},
		{"rate_limited", http.StatusTooManyRequests, refusal, "300", http.StatusTooManyRequests},
		{"timeout", http.StatusRequestTimeout, refusal, "", 0},
		{"server_error", http.StatusBadGateway, refusal, "", 0},
		{"malformed_rate_limit", http.StatusTooManyRequests, `{"success":`, "0", 0},
		{"missing_value", http.StatusOK, `{"success":true}`, "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var rolls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/tokens/verify") &&
					r.Header.Get("Authorization") == "Bearer "+oldValue:
					writeEnvelope(w, http.StatusOK, `{"success":true,"result":{"id":"`+tokID+`","status":"active"}}`)
				case r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/tokens/"+tokID+"/value"):
					rolls.Add(1)
					w.Header().Set("Retry-After", tc.retryAfter)
					writeEnvelope(w, tc.upstream, tc.body)
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			t.Cleanup(srv.Close)

			b, storage := newTestBackendWithAPI(t, srv.URL)
			ctx := context.Background()
			mustWrite(t, ctx, b, storage, "config", map[string]any{
				"cloudflare_account_id": testAccountID,
				"cloudflare_api_token":  oldValue,
				"disable_periodic_tidy": true,
			})
			resp, err := rotate(ctx, b, storage)
			if resp != nil || err == nil {
				t.Fatalf("expected only a roll error, got resp=%v err=%v", resp, err)
			}
			var coded logical.HTTPCodedError
			if tc.wantStatus == 0 {
				if errors.As(err, &coded) || !strings.Contains(err.Error(), "outcome is unknown") {
					t.Errorf("expected an uncoded unknown-outcome error, got %v", err)
				}
			} else {
				if !errors.As(err, &coded) || coded.Code() != tc.wantStatus {
					t.Errorf("expected coded HTTP %d refusal, got %v", tc.wantStatus, err)
				}
				want := fmt.Sprintf("Cloudflare refused the roll: cloudflare API PUT failed (status %d, code 7003)", tc.upstream)
				if !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "synthetic upstream text") {
					t.Errorf("expected safe refusal message containing %q, got %v", want, err)
				}
			}
			if cfg, err := getConfig(ctx, storage); err != nil || cfg == nil || cfg.APIToken != oldValue {
				t.Fatalf("failed roll did not preserve the stored credential (read error: %v)", err)
			}
			if got := rolls.Load(); got != 1 {
				t.Errorf("expected one roll attempt, got %d", got)
			}
			if ids, err := framework.ListWAL(ctx, storage); err != nil || len(ids) != 1 {
				t.Fatalf("expected one recovery WAL entry before rollback, got %v (err=%v)", ids, err)
			}
			if tc.wantStatus != 0 {
				resp, err := b.HandleRequest(ctx, &logical.Request{
					Operation: logical.RollbackOperation,
					Storage:   storage,
					Data:      map[string]any{"immediate": true},
				})
				if err != nil || (resp != nil && resp.IsError()) {
					t.Fatalf("rollback failed: resp=%v err=%v", resp, err)
				}
				if ids, err := framework.ListWAL(ctx, storage); err != nil || len(ids) != 0 {
					t.Fatalf("rollback should remove the WAL after verifying the old credential, got %v (err=%v)", ids, err)
				}
			}
		})
	}
}

// TestRotateRootAmbiguousFailureLeavesWAL: Cloudflare can commit the roll and
// then return an unreadable response. The old stored value must remain paired
// with a WAL that lets rollback diagnose the stranded credential.
func TestRotateRootAmbiguousFailureLeavesWAL(t *testing.T) {
	const tokID = "abcdef0123456789abcdef0123456789"
	fake, b, storage := newRotateEnv(t, "OLD", tokID)
	fake.truncateRollResponse = true
	ctx := context.Background()

	_, err := rotate(ctx, b, storage)
	if err == nil || !strings.Contains(err.Error(), "outcome is unknown") {
		t.Fatalf("expected an unknown-outcome error, got %v", err)
	}
	if fake.rollCalls != 1 {
		t.Fatalf("expected exactly one roll, got %d", fake.rollCalls)
	}
	if cfg, _ := getConfig(ctx, storage); cfg.APIToken != "OLD" {
		t.Fatalf("config changed without a decoded replacement value")
	}

	walIDs, err := framework.ListWAL(ctx, storage)
	if err != nil || len(walIDs) != 1 {
		t.Fatalf("expected the ambiguous rotation WAL to survive, got %v (err=%v)", walIDs, err)
	}
	entry, err := framework.GetWAL(ctx, storage, walIDs[0])
	if err != nil || entry.Kind != walKindRotateRoot {
		t.Fatalf("unexpected WAL entry %#v (err=%v)", entry, err)
	}

	cb, _ := b.(*cloudflareBackend)
	rbErr := cb.walRollback(ctx, &logical.Request{Storage: storage}, entry.Kind, entry.Data)
	if rbErr == nil || !strings.Contains(rbErr.Error(), "no longer authenticates") {
		t.Fatalf("rollback should keep flagging the stranded credential, got %v", rbErr)
	}
	if ids, listErr := framework.ListWAL(ctx, storage); listErr != nil || len(ids) != 1 {
		t.Fatalf("rollback should preserve the stranded credential WAL, got %v (err=%v)", ids, listErr)
	}
}

// TestRotateRootPersistFailureLeavesWAL: the roll happened but the new value
// could not be stored - the error gives dashboard recovery steps with no retry
// advice, never exposes the rolled secret in errors or logs, keeps the WAL,
// and lets the rollback pass diagnose the stranded credential loudly.
func TestRotateRootPersistFailureLeavesWAL(t *testing.T) {
	const tokID = "abcdef0123456789abcdef0123456789"
	fake, b, storage, logBuf := newRotateEnvWithLogs(t, "OLD-ROTATE-TOKEN", tokID)
	ctx := context.Background()

	_, err := rotate(ctx, b, &failingStorage{Storage: storage, failPutPrefix: configStoragePath})
	if err == nil {
		t.Fatal("expected a recovery-path error, got nil")
	}
	errText := err.Error()
	if !strings.Contains(errText, "Cloudflare dashboard") || !strings.Contains(errText, "config") {
		t.Fatalf("expected error to include Cloudflare dashboard and config recovery steps, got %q", errText)
	}
	lowerErr := strings.ToLower(errText)
	if strings.Contains(lowerErr, "retry") || strings.Contains(lowerErr, "rolls again") {
		t.Fatalf("persist-failure error must not advise retrying rotation, got %q", errText)
	}
	rolledValue := fake.getLiveValue()
	if strings.Contains(errText, rolledValue) {
		t.Fatalf("persist-failure error leaked the rolled token value")
	}
	if strings.Contains(logBuf.String(), rolledValue) {
		t.Fatalf("backend logs leaked the rolled token value on persist failure")
	}
	if fake.getRollCalls() != 1 {
		t.Fatalf("expected exactly one roll, got %d", fake.getRollCalls())
	}

	walIDs, err := framework.ListWAL(ctx, storage)
	if err != nil || len(walIDs) != 1 {
		t.Fatalf("expected the rotation WAL to survive, got %v (err=%v)", walIDs, err)
	}
	entry, err := framework.GetWAL(ctx, storage, walIDs[0])
	if err != nil || entry.Kind != walKindRotateRoot {
		t.Fatalf("unexpected WAL entry %#v (err=%v)", entry, err)
	}

	// The rollback pass must detect the stranded credential: the stored value
	// no longer authenticates because Cloudflare holds the rolled value.
	cb, _ := b.(*cloudflareBackend)
	rbErr := cb.walRollback(ctx, &logical.Request{Storage: storage}, entry.Kind, entry.Data)
	if rbErr == nil || !strings.Contains(rbErr.Error(), "no longer authenticates") {
		t.Fatalf("rollback should keep flagging the stranded credential, got %v", rbErr)
	}
	if strings.Contains(rbErr.Error(), rolledValue) || strings.Contains(logBuf.String(), rolledValue) {
		t.Fatalf("rollback output leaked the rolled token value")
	}
}

// TestRotateRootCallerCancelDuringRoll: once the roll has started, cancelling
// the caller's context must not abort the roll, persisting the new value, or
// deleting the WAL. The stored token must match Cloudflare's live value,
// exactly one roll must happen, no WAL may remain, and the new value must
// never appear in responses or logs.
func TestRotateRootCallerCancelDuringRoll(t *testing.T) {
	const tokID = "abcdef0123456789abcdef0123456789"
	fake, b, storage, logBuf := newRotateEnvWithLogs(t, "OLD-ROTATE-TOKEN", tokID)
	ctxStorage := &contextAwareStorage{Storage: storage}

	callerCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	callerDeadline, _ := callerCtx.Deadline()

	fake.onRoll = func() {
		cancel()
		time.Sleep(100 * time.Millisecond) // let a request-coupled client see the cancellation
	}

	resp, err := rotate(callerCtx, b, ctxStorage)

	cfg, cfgErr := getConfig(context.Background(), storage)
	if cfgErr != nil {
		t.Fatalf("getConfig: %v", cfgErr)
	}
	wantLive := fake.getLiveValue()
	if cfg.APIToken != wantLive {
		t.Fatalf("stored token does not match live Cloudflare token after caller cancel during roll (rotate err=%v)", err)
	}
	if err != nil || (resp != nil && resp.IsError()) {
		t.Fatalf("rotate failed after caller cancel during roll: err=%v resp=%v", err, resp)
	}
	if got := fake.getRollCalls(); got != 1 {
		t.Fatalf("expected exactly one roll, got %d", got)
	}
	walIDs, walErr := framework.ListWAL(context.Background(), storage)
	if walErr != nil || len(walIDs) != 0 {
		t.Fatalf("expected no WAL left after caller cancel during roll, got %v (err=%v)", walIDs, walErr)
	}

	ctxStorage.mu.Lock()
	putHasDeadline := ctxStorage.putConfigHasDeadline
	putDeadline := ctxStorage.putConfigDeadline
	delHasDeadline := ctxStorage.deleteWALHasDeadline
	delDeadline := ctxStorage.deleteWALDeadline
	ctxStorage.mu.Unlock()

	if !putHasDeadline || !putDeadline.After(callerDeadline) {
		t.Fatalf("config persist did not use a detached context with its own timeout (hasDeadline=%v, deadline=%v, callerDeadline=%v)", putHasDeadline, putDeadline, callerDeadline)
	}
	if !delHasDeadline || !delDeadline.After(callerDeadline) {
		t.Fatalf("WAL delete did not use a detached context with its own timeout (hasDeadline=%v, deadline=%v, callerDeadline=%v)", delHasDeadline, delDeadline, callerDeadline)
	}

	for k, v := range resp.Data {
		if s, ok := v.(string); ok && strings.Contains(s, wantLive) {
			t.Fatalf("response field %q leaked the rolled token value", k)
		}
	}
	if strings.Contains(logBuf.String(), wantLive) {
		t.Fatalf("backend logs leaked the rolled token value")
	}
}

// TestRotateRootCancelBeforeRoll: a context cancelled before the roll begins
// must not roll the token at Cloudflare, must leave the stored token
// unchanged, and must not leave a WAL behind.
func TestRotateRootCancelBeforeRoll(t *testing.T) {
	const (
		tokID    = "abcdef0123456789abcdef0123456789"
		oldValue = "OLD-ROTATE-TOKEN"
	)

	cases := []struct {
		name  string
		setup func(fake *rotateFakeCF, ctxStorage *contextAwareStorage, cancel context.CancelFunc)
	}{
		{
			name: "already_cancelled",
			setup: func(_ *rotateFakeCF, _ *contextAwareStorage, cancel context.CancelFunc) {
				cancel()
			},
		},
		{
			name: "cancelled_during_verify",
			setup: func(fake *rotateFakeCF, _ *contextAwareStorage, cancel context.CancelFunc) {
				fake.onVerify = func() { cancel() }
			},
		},
		{
			name: "cancelled_after_wal_before_roll",
			setup: func(_ *rotateFakeCF, ctxStorage *contextAwareStorage, cancel context.CancelFunc) {
				ctxStorage.onPutWAL = func() { cancel() }
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake, b, storage := newRotateEnv(t, oldValue, tokID)
			ctxStorage := &contextAwareStorage{Storage: storage}

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			tc.setup(fake, ctxStorage, cancel)

			_, err := rotate(ctx, b, ctxStorage)
			if err == nil {
				t.Fatal("expected rotation to abort when caller context is cancelled before roll")
			}
			if got := fake.getRollCalls(); got != 0 {
				t.Fatalf("expected 0 rolls on pre-roll cancellation, got %d", got)
			}
			cfg, cfgErr := getConfig(context.Background(), storage)
			if cfgErr != nil {
				t.Fatalf("getConfig: %v", cfgErr)
			}
			if cfg.APIToken != oldValue || fake.getLiveValue() != oldValue {
				t.Fatalf("stored or live token changed despite pre-roll cancellation")
			}
			walIDs, walErr := framework.ListWAL(context.Background(), storage)
			if walErr != nil || len(walIDs) != 0 {
				t.Fatalf("expected no WAL left on pre-roll cancellation, got %v (err=%v)", walIDs, walErr)
			}
		})
	}
}

// TestRotateRootWALRollbackHealthy: a leftover WAL from a rotation that in fact
// completed (stored credential authenticates) is reaped silently.
func TestRotateRootWALRollbackHealthy(t *testing.T) {
	const tokID = "abcdef0123456789abcdef0123456789"
	fake, b, storage := newRotateEnv(t, "OLD", tokID)
	ctx := context.Background()

	if resp, err := rotate(ctx, b, storage); err != nil || resp.IsError() {
		t.Fatalf("rotate: err=%v resp=%v", err, resp)
	}
	if ids, _ := framework.ListWAL(ctx, storage); len(ids) != 0 {
		t.Fatalf("happy-path rotation left a WAL behind: %v", ids)
	}
	if cfg, _ := getConfig(ctx, storage); cfg.APIToken != fake.liveValue {
		t.Fatalf("persisted value does not match Cloudflare's live value")
	}

	// Simulate a WAL that survived a completed rotation (e.g. DeleteWAL lost):
	// rollback must verify the healthy state and return nil so it gets reaped.
	cb, _ := b.(*cloudflareBackend)
	err := cb.walRollback(ctx, &logical.Request{Storage: storage}, walKindRotateRoot,
		map[string]interface{}{"token_type": tokenTypeAccount, "account_id": testAccountID, "token_id": tokID})
	if err != nil {
		t.Fatalf("rollback on a healthy state must be silent, got %v", err)
	}
}

// TestRotateRootRejectedInOAuthMode verifies the account context cannot be
// rotated when its credential is an OAuth grant: there is no parent token to
// roll, and nothing may be sent to Cloudflare.
func TestRotateRootRejectedInOAuthMode(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		writeEnvelope(w, http.StatusOK, `{"success":true,"result":{"id":"abcdef0123456789abcdef0123456789","status":"active"}}`)
	}))
	defer srv.Close()

	oauth := newFakeOAuthServer(t)
	b, storage, _ := newOAuthTestBackend(t, srv.URL, oauth)
	authorizeOAuth(t, b, storage)

	resp, err := b.HandleRequest(context.Background(), &logical.Request{
		Operation: logical.UpdateOperation,
		Path:      "config/rotate-root",
		Storage:   storage,
		Data:      map[string]interface{}{"token_type": tokenTypeAccount},
	})
	if err != nil {
		t.Fatalf("unexpected hard error: %v", err)
	}
	if resp == nil || !resp.IsError() || !strings.Contains(resp.Error().Error(), "config/oauth/start") {
		t.Fatalf("expected an error response naming config/oauth/start, got %v", resp)
	}
	if got := calls.Load(); got != 0 {
		t.Fatalf("cloudflare API got %d requests, want 0", got)
	}
}

func TestRotateRootWALRollbackAccountSwitch(t *testing.T) {
	const (
		tokID        = "abcdef0123456789abcdef0123456789"
		newAccountID = "fedcba9876543210fedcba9876543210"
	)

	t.Run("reaps_account_wal_without_calling_cloudflare_after_account_change", func(t *testing.T) {
		fake, b, storage, logBuf := newRotateEnvWithLogs(t, "OLD-ACCOUNT-TOKEN", tokID)
		fake.truncateRollResponse = true
		ctx := context.Background()

		if _, err := rotate(ctx, b, storage); err == nil {
			t.Fatal("expected interrupted rotate error, got nil")
		}

		walIDs, err := framework.ListWAL(ctx, storage)
		if err != nil || len(walIDs) != 1 {
			t.Fatalf("expected 1 WAL entry, got %v (err=%v)", walIDs, err)
		}
		entry, err := framework.GetWAL(ctx, storage, walIDs[0])
		if err != nil {
			t.Fatalf("GetWAL: %v", err)
		}

		// Operator recovers by switching config to a new Cloudflare account and token.
		resp, err := b.HandleRequest(ctx, &logical.Request{
			Operation: logical.UpdateOperation,
			Path:      "config",
			Storage:   storage,
			Data: map[string]interface{}{
				"cloudflare_account_id": newAccountID,
				"cloudflare_api_token":  "NEW-ACCOUNT-TOKEN",
			},
		})
		if err != nil || (resp != nil && resp.IsError()) {
			t.Fatalf("update config to new account: err=%v resp=%v", err, resp)
		}

		fake.mu.Lock()
		verifyBefore := fake.verifyCalls
		fake.mu.Unlock()

		cb := b.(*cloudflareBackend)
		if rbErr := cb.walRollback(ctx, &logical.Request{Storage: storage}, entry.Kind, entry.Data); rbErr != nil {
			t.Fatalf("expected stale account WAL to reap cleanly after account switch, got %v", rbErr)
		}

		fake.mu.Lock()
		verifyAfter := fake.verifyCalls
		fake.mu.Unlock()
		if verifyAfter != verifyBefore {
			t.Fatalf("expected 0 verify calls after account switch, got %d", verifyAfter-verifyBefore)
		}
		if strings.Contains(logBuf.String(), "CRITICAL") {
			t.Fatalf("unexpected CRITICAL log after account switch: %s", logBuf.String())
		}
	})

	t.Run("same_account_still_logs_critical_on_401", func(t *testing.T) {
		fake, b, storage, logBuf := newRotateEnvWithLogs(t, "OLD-ACCOUNT-TOKEN", tokID)
		fake.truncateRollResponse = true
		ctx := context.Background()

		if _, err := rotate(ctx, b, storage); err == nil {
			t.Fatal("expected interrupted rotate error, got nil")
		}

		walIDs, err := framework.ListWAL(ctx, storage)
		if err != nil || len(walIDs) != 1 {
			t.Fatalf("expected 1 WAL entry, got %v (err=%v)", walIDs, err)
		}
		entry, err := framework.GetWAL(ctx, storage, walIDs[0])
		if err != nil {
			t.Fatalf("GetWAL: %v", err)
		}

		cb := b.(*cloudflareBackend)
		rbErr := cb.walRollback(ctx, &logical.Request{Storage: storage}, entry.Kind, entry.Data)
		if rbErr == nil || !strings.Contains(rbErr.Error(), "no longer authenticates") {
			t.Fatalf("expected CRITICAL auth error for same account, got %v", rbErr)
		}
		if !strings.Contains(logBuf.String(), "CRITICAL") {
			t.Fatalf("expected CRITICAL log for same account, got %q", logBuf.String())
		}
	})

	t.Run("user_wal_still_verifies_user_token_after_account_change", func(t *testing.T) {
		var mu sync.Mutex
		var paths []string
		validUserToken := "VALID-USER-TOKEN"

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			paths = append(paths, r.Method+" "+r.URL.Path)
			mu.Unlock()
			bearer := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if bearer != validUserToken {
				writeEnvelope(w, http.StatusUnauthorized, `{"success":false,"errors":[{"code":10000,"message":"invalid token"}]}`)
				return
			}
			writeEnvelope(w, http.StatusOK, `{"success":true,"result":{"id":"`+tokID+`","status":"active"}}`)
		}))
		defer srv.Close()

		logBuf := &syncBuffer{}
		storage := &logical.InmemStorage{}
		conf := logical.TestBackendConfig()
		conf.StorageView = storage
		conf.Logger = hclog.New(&hclog.LoggerOptions{
			Name:   "rotate-root-test",
			Output: logBuf,
			Level:  hclog.Trace,
		})
		cb := newBackend(newPluginMetrics(prometheus.NewRegistry()))
		cb.apiBaseURL = srv.URL
		if err := cb.Setup(context.Background(), conf); err != nil {
			t.Fatalf("setup: %v", err)
		}

		ctx := context.Background()
		mustWrite(t, ctx, cb, storage, "config", map[string]interface{}{
			"cloudflare_account_id":     newAccountID,
			"cloudflare_api_token":      "NEW-ACCOUNT-TOKEN",
			"cloudflare_user_api_token": "OLD-USER-TOKEN",
		})

		walData := map[string]interface{}{
			"token_type": tokenTypeUser,
			"account_id": testAccountID,
			"token_id":   tokID,
		}
		rbErr := cb.walRollback(ctx, &logical.Request{Storage: storage}, walKindRotateRoot, walData)
		if rbErr == nil || !strings.Contains(rbErr.Error(), "no longer authenticates") {
			t.Fatalf("expected user WAL 401 error after account change, got %v", rbErr)
		}
		if !strings.Contains(logBuf.String(), "CRITICAL") {
			t.Fatalf("expected CRITICAL log for invalid user token, got %q", logBuf.String())
		}

		mu.Lock()
		gotPaths := append([]string(nil), paths...)
		mu.Unlock()
		if len(gotPaths) != 1 || gotPaths[0] != "GET /user/tokens/verify" {
			t.Fatalf("expected GET /user/tokens/verify, got %v", gotPaths)
		}

		// Replacing user token allows the user WAL to be reaped.
		resp, err := cb.HandleRequest(ctx, &logical.Request{
			Operation: logical.UpdateOperation,
			Path:      "config",
			Storage:   storage,
			Data:      map[string]interface{}{"cloudflare_user_api_token": validUserToken},
		})
		if err != nil || (resp != nil && resp.IsError()) {
			t.Fatalf("update user token: err=%v resp=%v", err, resp)
		}
		if rbErr := cb.walRollback(ctx, &logical.Request{Storage: storage}, walKindRotateRoot, walData); rbErr != nil {
			t.Fatalf("expected user WAL to reap once user token is valid, got %v", rbErr)
		}
	})

	t.Run("legacy_account_wal_without_account_id_verifies_current_account", func(t *testing.T) {
		var mu sync.Mutex
		var paths []string

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			paths = append(paths, r.Method+" "+r.URL.Path)
			mu.Unlock()
			writeEnvelope(w, http.StatusOK, `{"success":true,"result":{"id":"`+tokID+`","status":"active"}}`)
		}))
		defer srv.Close()

		ctx := context.Background()
		cb, storage := newTestBackendWithAPI(t, srv.URL)
		mustWrite(t, ctx, cb, storage, "config", map[string]interface{}{
			"cloudflare_account_id": newAccountID,
			"cloudflare_api_token":  "ACCOUNT-TOKEN",
		})

		walData := map[string]interface{}{
			"token_type": tokenTypeAccount,
			"token_id":   tokID,
		}
		if err := cb.walRollback(ctx, &logical.Request{Storage: storage}, walKindRotateRoot, walData); err != nil {
			t.Fatalf("expected legacy account WAL without account_id to verify current account and reap, got %v", err)
		}

		mu.Lock()
		gotPaths := append([]string(nil), paths...)
		mu.Unlock()
		wantPath := "GET /accounts/" + newAccountID + "/tokens/verify"
		if len(gotPaths) != 1 || gotPaths[0] != wantPath {
			t.Fatalf("expected %q, got %v", wantPath, gotPaths)
		}
	})
}

func TestRotateRootWALRollbackReleasesLockDuringVerify(t *testing.T) {
	const tokID = "abcdef0123456789abcdef0123456789"
	verifyStarted := make(chan struct{})
	releaseVerify := make(chan struct{})
	var verifyOnce sync.Once

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		verifyOnce.Do(func() {
			close(verifyStarted)
		})
		<-releaseVerify
		writeEnvelope(w, http.StatusOK, `{"success":true,"result":{"id":"`+tokID+`","status":"active"}}`)
	}))
	defer srv.Close()

	ctx := context.Background()
	cb, storage := newTestBackendWithAPI(t, srv.URL)
	mustWrite(t, ctx, cb, storage, "config", map[string]interface{}{
		"cloudflare_account_id": testAccountID,
		"cloudflare_api_token":  "PARENT-TOKEN",
	})

	rbDone := make(chan error, 1)
	go func() {
		rbDone <- cb.walRollback(ctx, &logical.Request{Storage: storage}, walKindRotateRoot, map[string]interface{}{
			"token_type": tokenTypeAccount,
			"account_id": testAccountID,
			"token_id":   tokID,
		})
	}()

	select {
	case <-verifyStarted:
	case <-time.After(5 * time.Second):
		close(releaseVerify)
		t.Fatal("timed out waiting for walRollback verify call")
	}

	// Writing a role requires b.lock.Lock(); completing while verifyToken is
	// blocked proves b.lock was released before calling Cloudflare.
	roleDone := make(chan error, 1)
	go func() {
		resp, err := cb.HandleRequest(ctx, &logical.Request{
			Operation: logical.CreateOperation,
			Path:      "role/concurrent",
			Storage:   storage,
			Data: map[string]interface{}{
				"token_type": tokenTypeAccount,
				"policies":   testPoliciesAccount,
			},
		})
		if err == nil && resp != nil && resp.IsError() {
			err = resp.Error()
		}
		roleDone <- err
	}()

	select {
	case err := <-roleDone:
		if err != nil {
			close(releaseVerify)
			t.Fatalf("concurrent role write failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		close(releaseVerify)
		t.Fatal("role write blocked while walRollback was waiting on Cloudflare")
	}

	close(releaseVerify)
	if err := <-rbDone; err != nil {
		t.Fatalf("walRollback failed: %v", err)
	}
}
