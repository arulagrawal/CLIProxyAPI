package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
)

func TestClientKeyRoutingPrimaryThenEligibleShared(t *testing.T) {
	manager := NewManager(nil, &RoundRobinSelector{}, nil)
	manager.executors["gemini"] = schedulerTestExecutor{}
	for _, id := range []string{"primary", "shared", "unassigned"} {
		if _, err := manager.Register(context.Background(), &Auth{ID: id, Index: id, Provider: "gemini", Status: StatusActive}); err != nil {
			t.Fatal(err)
		}
	}
	secret := strings.Repeat("12", 32)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("tenant-key"))
	fingerprint := hex.EncodeToString(mac.Sum(nil))
	fiveHourLimit, weeklyLimit := 20, 40
	cfg := &config.Config{}
	cfg.ClientKeyRouting = config.ClientKeyRouting{
		Secret: secret,
		Keys: map[string]config.ClientKeyRoutePolicy{
			fingerprint: {Primary: []string{"primary"}, Shared: []config.ClientKeySharedConnection{
				{AuthIndex: "shared", FiveHourRemaining: 99, WeeklyRemaining: 99},
			}},
		},
		Connections: map[string]config.ClientKeyConnectionSharing{
			"shared": {OthersFiveHour: &fiveHourLimit, OthersWeekly: &weeklyLimit},
		},
	}
	manager.SetConfig(cfg)
	ctx := usage.WithAPIKey(context.Background(), "tenant-key")
	now := time.Now()
	reading := ClientKeyQuotaReading{
		ObservedAt: now.Add(-time.Minute).UnixMilli(), FiveHourResetAt: now.Add(time.Hour).UnixMilli(),
		WeeklyResetAt: now.Add(24 * time.Hour).UnixMilli(), FiveHourRemaining: 60, WeeklyRemaining: 80,
	}
	triedPrimary := map[string]struct{}{"primary": {}}
	for _, test := range []struct {
		name    string
		tried   map[string]struct{}
		reading ClientKeyQuotaReading
		pin     string
		want    string
	}{
		{name: "primary first", reading: reading, want: "primary"},
		{name: "borrow after primary", tried: triedPrimary, reading: reading, want: "shared"},
		{name: "unknown quota", tried: triedPrimary},
		{name: "stale quota", tried: triedPrimary, reading: mutateReading(reading, func(q *ClientKeyQuotaReading) { q.ObservedAt = now.Add(-time.Hour).UnixMilli() })},
		{name: "expired reset", tried: triedPrimary, reading: mutateReading(reading, func(q *ClientKeyQuotaReading) { q.WeeklyResetAt = now.UnixMilli() })},
		{name: "others under both limits", tried: triedPrimary, want: "shared",
			reading: mutateReading(reading, func(q *ClientKeyQuotaReading) { q.OthersFiveHourUsed, q.OthersWeeklyUsed = 19.9, 39.9 })},
		{name: "others at the five hour limit", tried: triedPrimary, reading: mutateReading(reading, func(q *ClientKeyQuotaReading) { q.OthersFiveHourUsed = 20 })},
		{name: "others at the weekly limit", tried: triedPrimary, reading: mutateReading(reading, func(q *ClientKeyQuotaReading) { q.OthersWeeklyUsed = 40 })},
		{name: "outside pin", reading: reading, pin: "unassigned"},
	} {
		t.Run(test.name, func(t *testing.T) {
			manager.ReplaceClientKeyQuota(map[string]ClientKeyQuotaReading{"shared": test.reading})
			options := executor.Options{Metadata: map[string]any{}}
			if test.pin != "" {
				options.Metadata[executor.PinnedAuthMetadataKey] = test.pin
			}
			auth, _, _, err := manager.pickNextMixed(ctx, []string{"gemini"}, "", options, test.tried)
			if test.want == "" {
				if err == nil || auth != nil {
					t.Fatalf("expected rejection, selected %v with %v", auth, err)
				}
			} else if err != nil || auth == nil || auth.Index != test.want {
				t.Fatalf("expected %q, selected %v with %v", test.want, auth, err)
			}
			if got := pinnedAuthIDFromMetadata(options.Metadata); got != test.pin {
				t.Fatalf("request pin changed to %q", got)
			}
		})
	}
}

func mutateReading(reading ClientKeyQuotaReading, mutate func(*ClientKeyQuotaReading)) ClientKeyQuotaReading {
	mutate(&reading)
	return reading
}

type scopedRetryExecutor struct {
	schedulerTestExecutor
	calls []string
}

func (e *scopedRetryExecutor) Execute(_ context.Context, auth *Auth, _ executor.Request, _ executor.Options) (executor.Response, error) {
	e.calls = append(e.calls, auth.ID)
	if auth.ID == "scoped-retry-primary" {
		return executor.Response{}, &Error{Code: "quota_exhausted", Message: "quota exhausted", HTTPStatus: 429}
	}
	return executor.Response{Payload: []byte(auth.ID)}, nil
}

func (e *scopedRetryExecutor) ExecuteStream(ctx context.Context, auth *Auth, req executor.Request, opts executor.Options) (*executor.StreamResult, error) {
	response, err := e.Execute(ctx, auth, req, opts)
	if err != nil {
		return nil, err
	}
	chunks := make(chan executor.StreamChunk, 1)
	chunks <- executor.StreamChunk{Payload: response.Payload}
	close(chunks)
	return &executor.StreamResult{Chunks: chunks}, nil
}

func TestClientKeyRoutingRetryAndStream(t *testing.T) {
	const primary = "scoped-retry-primary"
	const shared = "scoped-retry-shared"
	const unrelated = "scoped-retry-unrelated"
	const model = "scoped-retry-model"
	for _, stream := range []bool{false, true} {
		manager := NewManager(nil, &RoundRobinSelector{}, nil)
		exec := &scopedRetryExecutor{}
		manager.executors["gemini"] = exec
		for _, id := range []string{primary, shared, unrelated} {
			if _, err := manager.Register(context.Background(), &Auth{ID: id, Index: id, Provider: "gemini", Status: StatusActive}); err != nil {
				t.Fatal(err)
			}
			registry.GetGlobalRegistry().RegisterClient(id, "gemini", []*registry.ModelInfo{{ID: model}})
			t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(id) })
		}
		secret := strings.Repeat("12", 32)
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte("tenant-key"))
		cfg := &config.Config{}
		cfg.ClientKeyRouting = config.ClientKeyRouting{
			Secret: secret,
			Keys: map[string]config.ClientKeyRoutePolicy{
				hex.EncodeToString(mac.Sum(nil)): {Primary: []string{primary}, Shared: []config.ClientKeySharedConnection{
					{AuthIndex: shared},
				}},
			},
		}
		manager.SetConfig(cfg)
		now := time.Now()
		manager.ReplaceClientKeyQuota(map[string]ClientKeyQuotaReading{
			shared: {ObservedAt: now.Add(-time.Minute).UnixMilli(), FiveHourResetAt: now.Add(time.Hour).UnixMilli(),
				WeeklyResetAt: now.Add(24 * time.Hour).UnixMilli(), FiveHourRemaining: 60, WeeklyRemaining: 80},
		})
		ctx := usage.WithAPIKey(context.Background(), "tenant-key")
		if stream {
			result, err := manager.ExecuteStream(ctx, []string{"gemini"}, executor.Request{Model: model}, executor.Options{})
			if err != nil {
				t.Fatalf("stream: %v", err)
			}
			for chunk := range result.Chunks {
				if chunk.Err != nil || string(chunk.Payload) != shared {
					t.Fatalf("stream chunk = %#v", chunk)
				}
			}
		} else {
			result, err := manager.Execute(ctx, []string{"gemini"}, executor.Request{Model: model}, executor.Options{})
			if err != nil || string(result.Payload) != shared {
				t.Fatalf("execute = %s, %v", result.Payload, err)
			}
		}
		if !reflect.DeepEqual(exec.calls, []string{primary, shared}) {
			t.Fatalf("stream=%v upstream attempts = %v", stream, exec.calls)
		}
	}
}

func TestClientKeyRoutingOthersLimitsDefaultAndValidate(t *testing.T) {
	routing := config.ClientKeyRouting{}
	if five, weekly := routing.OthersLimits("any"); five != 50 || weekly != 25 {
		t.Fatalf("default limits = %d/%d, want 50/25", five, weekly)
	}
	limit := 100
	routing.Connections = map[string]config.ClientKeyConnectionSharing{"claude": {OthersFiveHour: &limit}}
	if five, weekly := routing.OthersLimits("claude"); five != 100 || weekly != 25 {
		t.Fatalf("partial limits = %d/%d, want 100/25", five, weekly)
	}
	if err := routing.Validate(); err != nil {
		t.Fatal(err)
	}
	limit = 101
	if err := routing.Validate(); err == nil {
		t.Fatal("accepted a limit above 100")
	}
}
