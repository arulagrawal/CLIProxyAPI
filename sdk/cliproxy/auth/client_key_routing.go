package auth

import (
	"context"
	"maps"
	"math"
	"net/http"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/usage"
)

// ClientKeyQuotaReading is an observation published by the quota collector.
// It expires on both age and the upstream window reset.
type ClientKeyQuotaReading struct {
	ObservedAt        int64   `json:"observed_at"`
	FiveHourResetAt   int64   `json:"five_hour_reset_at"`
	WeeklyResetAt     int64   `json:"weekly_reset_at"`
	FiveHourRemaining float64 `json:"five_hour_remaining"`
	WeeklyRemaining   float64 `json:"weekly_remaining"`
	// Keys holds each routed key's attributed consumption of this connection's current
	// windows, keyed by routing fingerprint. A key absent here has consumed nothing.
	Keys map[string]ClientKeyQuotaUsage `json:"keys,omitempty"`
}

// ClientKeyQuotaUsage is the percentage of each window one key has consumed.
type ClientKeyQuotaUsage struct {
	FiveHourUsed float64 `json:"five_hour_used"`
	WeeklyUsed   float64 `json:"weekly_used"`
}

const clientKeyQuotaMaxAge = 15 * time.Minute

func validRemaining(value float64) bool {
	return !math.IsNaN(value) && value >= 0 && value <= 100
}

func (q ClientKeyQuotaReading) allows(rule config.ClientKeySharedConnection, fingerprint string, now time.Time) bool {
	used := q.Keys[fingerprint]
	if (rule.FiveHourLimit != nil && !(used.FiveHourUsed < float64(*rule.FiveHourLimit))) ||
		(rule.WeeklyLimit != nil && !(used.WeeklyUsed < float64(*rule.WeeklyLimit))) {
		return false
	}
	observed := time.UnixMilli(q.ObservedAt)
	return q.ObservedAt > 0 && !observed.After(now) && now.Sub(observed) < clientKeyQuotaMaxAge &&
		currentClientKeyQuotaWindow(q.FiveHourResetAt, q.FiveHourRemaining, now) &&
		currentClientKeyQuotaWindow(q.WeeklyResetAt, q.WeeklyRemaining, now) &&
		validRemaining(q.FiveHourRemaining) && validRemaining(q.WeeklyRemaining) &&
		q.FiveHourRemaining > float64(rule.FiveHourRemaining) && q.WeeklyRemaining > float64(rule.WeeklyRemaining)
}

func currentClientKeyQuotaWindow(reset int64, remaining float64, now time.Time) bool {
	return reset > now.UnixMilli() || (reset == 0 && remaining == 100)
}

// ReplaceClientKeyQuota installs a complete, immutable observation snapshot.
func (m *Manager) ReplaceClientKeyQuota(readings map[string]ClientKeyQuotaReading) {
	snapshot := maps.Clone(readings)
	m.clientKeyQuota.Store(&snapshot)
}

func (m *Manager) ClientKeyPolicy(ctx context.Context) (config.ClientKeyRoutePolicy, bool) {
	_, policy, ok := m.clientKeyPolicyWithFingerprint(ctx)
	return policy, ok
}

func (m *Manager) clientKeyPolicyWithFingerprint(ctx context.Context) (string, config.ClientKeyRoutePolicy, bool) {
	if m == nil {
		return "", config.ClientKeyRoutePolicy{}, false
	}
	cfg := m.runtimeConfigSnapshot()
	if cfg == nil {
		return "", config.ClientKeyRoutePolicy{}, false
	}
	return cfg.ClientKeyRouting.PolicyWithFingerprint(usage.APIKeyFromContext(ctx))
}

func (m *Manager) clientKeyAuthIDs() map[string]string {
	m.mu.RLock()
	defer m.mu.RUnlock()

	ids := make(map[string]string, len(m.auths))
	for id, auth := range m.auths {
		if auth.Index == "" {
			continue
		}
		if _, exists := ids[auth.Index]; exists {
			ids[auth.Index] = ""
			continue
		}
		ids[auth.Index] = id
	}
	return ids
}

func (m *Manager) pickClientKeyAuth(ctx context.Context, providers []string, model string, opts executor.Options, tried map[string]struct{}, policy config.ClientKeyRoutePolicy) (*Auth, ProviderExecutor, string, error) {
	noConnection := scopedConnectionUnavailable()
	if m.HomeEnabled() {
		return nil, nil, "", noConnection
	}

	ids := m.clientKeyAuthIDs()
	allowed := append([]string(nil), policy.Primary...)
	readings := m.clientKeyQuota.Load()
	now := time.Now()
	if readings != nil {
		fingerprint, _, _ := m.clientKeyPolicyWithFingerprint(ctx)
		for _, shared := range policy.Shared {
			if (*readings)[shared.AuthIndex].allows(shared, fingerprint, now) {
				allowed = append(allowed, shared.AuthIndex)
			}
		}
	}

	requestPin := pinnedAuthIDFromMetadata(opts.Metadata)
	opts.EnsureMetadata()
	defer func() {
		if requestPin == "" {
			delete(opts.Metadata, executor.PinnedAuthMetadataKey)
		} else {
			opts.Metadata[executor.PinnedAuthMetadataKey] = requestPin
		}
	}()
	for _, index := range allowed {
		id := ids[index]
		if id == "" || (requestPin != "" && id != requestPin) {
			continue
		}
		if _, used := tried[id]; used {
			continue
		}
		opts.Metadata[executor.PinnedAuthMetadataKey] = id
		auth, exec, provider, err := m.pickNextMixedUnscoped(ctx, providers, model, opts, tried)
		if err == nil && auth != nil && auth.ID == id && auth.Index == index {
			return auth, exec, provider, nil
		}
		if ctx != nil && ctx.Err() != nil {
			return nil, nil, "", ctx.Err()
		}
		if err != nil && isSchedulerRejectError(err) {
			return nil, nil, "", err
		}
	}
	return nil, nil, "", noConnection
}

func scopedConnectionUnavailable() *Error {
	return &Error{Code: "scoped_connection_unavailable", Message: "no permitted upstream connection can serve this request", HTTPStatus: http.StatusServiceUnavailable}
}
