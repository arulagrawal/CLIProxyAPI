package config

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

// ClientKeyRouting associates native client keys with their upstream connections.
type ClientKeyRouting struct {
	Secret string                          `yaml:"secret-key" json:"-"`
	Keys   map[string]ClientKeyRoutePolicy `yaml:"keys" json:"keys"`
}

type ClientKeyRoutePolicy struct {
	Primary []string                    `yaml:"primary" json:"primary"`
	Shared  []ClientKeySharedConnection `yaml:"shared,omitempty" json:"shared,omitempty"`
}

type ClientKeySharedConnection struct {
	AuthIndex         string `yaml:"auth_index" json:"auth_index"`
	FiveHourRemaining int    `yaml:"five_hour_remaining" json:"five_hour_remaining"`
	WeeklyRemaining   int    `yaml:"weekly_remaining" json:"weekly_remaining"`
	// Limits cap the percentage of each upstream window this key may consume on the
	// connection. A nil limit leaves that window uncapped.
	FiveHourLimit *int `yaml:"five_hour_limit,omitempty" json:"five_hour_limit,omitempty"`
	WeeklyLimit   *int `yaml:"weekly_limit,omitempty" json:"weekly_limit,omitempty"`
}

func (r ClientKeyRouting) Policy(key string) (ClientKeyRoutePolicy, bool) {
	_, policy, ok := r.PolicyWithFingerprint(key)
	return policy, ok
}

// PolicyWithFingerprint also returns the key's routing fingerprint, the identity
// under which quota observers attribute usage to the key.
func (r ClientKeyRouting) PolicyWithFingerprint(key string) (string, ClientKeyRoutePolicy, bool) {
	if len(r.Keys) == 0 || key == "" {
		return "", ClientKeyRoutePolicy{}, false
	}
	digest := hmac.New(sha256.New, []byte(r.Secret))
	digest.Write([]byte(key))
	fingerprint := hex.EncodeToString(digest.Sum(nil))
	policy, ok := r.Keys[fingerprint]
	return fingerprint, policy, ok
}

func (r ClientKeyRouting) Validate() error {
	if len(r.Keys) == 0 {
		return nil
	}
	if secret, err := hex.DecodeString(r.Secret); err != nil || len(secret) != 32 {
		return fmt.Errorf("key routing requires a 32-byte hexadecimal secret")
	}
	for fingerprint, rule := range r.Keys {
		if digest, err := hex.DecodeString(fingerprint); err != nil || len(digest) != 32 || fingerprint != strings.ToLower(fingerprint) {
			return fmt.Errorf("invalid client key routing fingerprint")
		}
		if len(rule.Primary) == 0 {
			return fmt.Errorf("client key routing requires a primary connection")
		}
		seen := make(map[string]bool, len(rule.Primary)+len(rule.Shared))
		for _, index := range rule.Primary {
			if index == "" || strings.TrimSpace(index) != index || seen[index] {
				return fmt.Errorf("invalid or duplicate primary connection")
			}
			seen[index] = true
		}
		for _, shared := range rule.Shared {
			index := shared.AuthIndex
			if index == "" || strings.TrimSpace(index) != index || seen[index] {
				return fmt.Errorf("invalid or duplicate shared connection")
			}
			if shared.FiveHourRemaining < 0 || shared.FiveHourRemaining > 100 || shared.WeeklyRemaining < 0 || shared.WeeklyRemaining > 100 {
				return fmt.Errorf("quota reserves must be between 0 and 100 percent")
			}
			for _, limit := range []*int{shared.FiveHourLimit, shared.WeeklyLimit} {
				if limit != nil && (*limit < 0 || *limit > 100) {
					return fmt.Errorf("quota limits must be between 0 and 100 percent")
				}
			}
			seen[index] = true
		}
	}
	return nil
}
