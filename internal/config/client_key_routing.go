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
	// Connections holds per-connection sharing limits, keyed by auth index.
	Connections map[string]ClientKeyConnectionSharing `yaml:"connections,omitempty" json:"connections,omitempty"`
}

type ClientKeyRoutePolicy struct {
	Primary []string                    `yaml:"primary" json:"primary"`
	Shared  []ClientKeySharedConnection `yaml:"shared,omitempty" json:"shared,omitempty"`
}

// ClientKeySharedConnection names a connection a key may borrow. The per-key quota
// fields are accepted so configurations written before limits moved to the connection
// keep loading; they are not enforced.
type ClientKeySharedConnection struct {
	AuthIndex         string `yaml:"auth_index" json:"auth_index"`
	FiveHourRemaining int    `yaml:"five_hour_remaining,omitempty" json:"five_hour_remaining,omitempty"`
	WeeklyRemaining   int    `yaml:"weekly_remaining,omitempty" json:"weekly_remaining,omitempty"`
	FiveHourLimit     *int   `yaml:"five_hour_limit,omitempty" json:"five_hour_limit,omitempty"`
	WeeklyLimit       *int   `yaml:"weekly_limit,omitempty" json:"weekly_limit,omitempty"`
}

// ClientKeyConnectionSharing caps what every key that does not own a connection may
// use of it together, as a percentage of each upstream window.
type ClientKeyConnectionSharing struct {
	OthersFiveHour *int `yaml:"others_five_hour,omitempty" json:"others_five_hour,omitempty"`
	OthersWeekly   *int `yaml:"others_weekly,omitempty" json:"others_weekly,omitempty"`
}

const (
	DefaultOthersFiveHourLimit = 50
	DefaultOthersWeeklyLimit   = 25
)

// OthersLimits returns the percentage of the five-hour and weekly windows that keys
// not owning the connection may use in total.
func (r ClientKeyRouting) OthersLimits(authIndex string) (fiveHour, weekly int) {
	sharing := r.Connections[authIndex]
	fiveHour, weekly = DefaultOthersFiveHourLimit, DefaultOthersWeeklyLimit
	if sharing.OthersFiveHour != nil {
		fiveHour = *sharing.OthersFiveHour
	}
	if sharing.OthersWeekly != nil {
		weekly = *sharing.OthersWeekly
	}
	return fiveHour, weekly
}

func (r ClientKeyRouting) Policy(key string) (ClientKeyRoutePolicy, bool) {
	if len(r.Keys) == 0 || key == "" {
		return ClientKeyRoutePolicy{}, false
	}
	digest := hmac.New(sha256.New, []byte(r.Secret))
	digest.Write([]byte(key))
	policy, ok := r.Keys[hex.EncodeToString(digest.Sum(nil))]
	return policy, ok
}

func (r ClientKeyRouting) Validate() error {
	for index, sharing := range r.Connections {
		if index == "" || strings.TrimSpace(index) != index {
			return fmt.Errorf("invalid shared connection limit")
		}
		for _, limit := range []*int{sharing.OthersFiveHour, sharing.OthersWeekly} {
			if limit != nil && (*limit < 0 || *limit > 100) {
				return fmt.Errorf("connection sharing limits must be between 0 and 100 percent")
			}
		}
	}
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
