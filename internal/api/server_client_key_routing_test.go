package api

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
)

func TestClientKeyRoutingConfigRoundTrip(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "test-management-key")
	server := newTestServer(t)
	if err := os.WriteFile(server.configFilePath, []byte("config-version: 8\naccess: {api-keys: [test-key, unrestricted]}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadConfig(server.configFilePath)
	if err != nil {
		t.Fatal(err)
	}
	server.mgmt.SetConfig(cfg)
	secret := strings.Repeat("12", 32)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("test-key"))
	fp := hex.EncodeToString(mac.Sum(nil))
	body := fmt.Sprintf(`{"secret-key":%q,"keys":{%q:{"primary":["primary"]}}}`, secret, fp)

	do := func(method, path, key, data, revision string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(data))
		req.RemoteAddr = "127.0.0.1:1234"
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("Content-Type", "application/json")
		if revision != "" {
			req.Header.Set("If-Match", revision)
		}
		rec := httptest.NewRecorder()
		server.engine.ServeHTTP(rec, req)
		return rec
	}
	configPath := "/v8/management/config.yaml"
	current := do(http.MethodGet, configPath, "test-management-key", "", "")
	if current.Code != http.StatusOK || current.Header().Get("ETag") == "" {
		t.Fatalf("read config status = %d, body = %s", current.Code, current.Body.String())
	}
	put := do(http.MethodPut, "/v8/management/config/access/key-routing", "test-management-key", body, current.Header().Get("ETag"))
	if put.Code != http.StatusOK {
		t.Fatalf("write routing status = %d, body = %s", put.Code, put.Body.String())
	}
	reloaded, err := config.LoadConfig(server.configFilePath)
	if err != nil {
		t.Fatal(err)
	}
	rule, ok := reloaded.ClientKeyRouting.Policy("test-key")
	if !ok || len(rule.Primary) != 1 || rule.Primary[0] != "primary" {
		t.Fatalf("loaded policy = %#v, %v", rule, ok)
	}
	server.handlers.AuthManager.SetConfig(reloaded)
	server.UpdateClients(reloaded)
	modelID := "omc-client-key-test-model"
	registry.GetGlobalRegistry().RegisterClient("omc-client-key-model-fixture", "claude", []*registry.ModelInfo{{ID: modelID}})
	t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient("omc-client-key-model-fixture") })

	if response := do(http.MethodPost, "/v1/chat/completions", "test-key", fmt.Sprintf(`{"model":%q,"messages":[]}`, modelID), ""); response.Code != http.StatusServiceUnavailable || !strings.Contains(response.Body.String(), "no permitted upstream connection") {
		t.Fatalf("scoped missing connection returned %d %s", response.Code, response.Body.String())
	}
	if response := do(http.MethodPost, "/v1/images/generations", "test-key", "{}", ""); response.Code != http.StatusForbidden {
		t.Fatalf("scoped unsupported route returned %d", response.Code)
	}
	if response := do(http.MethodGet, "/v8/management/routing/client-key-quota", "test-key", "", ""); response.Code != http.StatusUnauthorized {
		t.Fatalf("quota management route accepted a client key: %d", response.Code)
	}
}
