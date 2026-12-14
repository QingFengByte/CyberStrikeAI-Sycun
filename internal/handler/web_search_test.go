package handler

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cyberstrike-ai/internal/config"
	"cyberstrike-ai/internal/mcp"
	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
	"gopkg.in/yaml.v3"
)

func TestWebSearchSettingsPersistenceAndSecrets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	os.WriteFile(path, []byte("custom_section: keep-me\n"), 0600)
	cfg := &config.Config{}
	server := mcp.NewServer(zap.NewNop())
	h := NewConfigHandler(path, cfg, server, nil, nil, nil, nil, zap.NewNop())
	r := gin.New()
	r.GET("/search", h.GetWebSearch)
	r.PUT("/search", h.UpdateWebSearch)
	r.POST("/search/test", h.TestWebSearch)
	call := func(method, path, body string, status int) string {
		t.Helper()
		w := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)
		if w.Code != status {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	body := `{"enabled":true,"provider":"brave","brave_api_key":"fixture-secret","proxy_url":"http://user:password@localhost:8080","max_results":5,"timeout_seconds":30}`
	response := call("PUT", "/search", body, 200)
	for _, secret := range []string{"fixture-secret", "password", "localhost"} {
		if strings.Contains(response, secret) || strings.Contains(call("GET", "/search", "", 200), secret) {
			t.Fatal("secret exposed")
		}
	}
	if len(server.GetAllTools()) != 1 {
		t.Fatal("tool not activated")
	}
	call("PUT", "/search", `{"enabled":true,"provider":"brave","brave_api_key":"","proxy_url":"********"}`, 200)
	current := h.webSearch.Config()
	if current.BraveAPIKey != "fixture-secret" || !strings.Contains(current.ProxyURL, "password") {
		t.Fatal("blank key or masked proxy erased saved secret")
	}
	raw, _ := os.ReadFile(path)
	var saved config.Config
	if yaml.Unmarshal(raw, &saved) != nil || saved.WebSearch.BraveAPIKey != "fixture-secret" || !strings.Contains(string(raw), "custom_section: keep-me") {
		t.Fatal("persistence lost fields")
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0600 {
		t.Fatal("secret file permissions")
	}
	call("PUT", "/search", `{"enabled":true,"provider":"brave","clear_keys":["brave"]}`, 400)
	if h.webSearch.Config() != current {
		t.Fatal("invalid save changed runtime")
	}
	call("POST", "/search/test", `{"provider":"tavily"}`, 400)
	if h.webSearch.Config() != current {
		t.Fatal("probe changed runtime")
	}
	h.configPath = filepath.Join(path, "missing")
	call("PUT", "/search", `{"enabled":false,"provider":"duckduckgo"}`, 500)
	if h.webSearch.Config() != current {
		t.Fatal("failed save changed runtime")
	}
	h.configPath = path
	call("PUT", "/search", `{"enabled":false,"provider":"brave","clear_keys":["brave"],"proxy_url":""}`, 200)
	if h.webSearch.Config().BraveAPIKey != "" || h.webSearch.Config().ProxyURL != "" || len(server.GetAllTools()) != 0 {
		t.Fatal("disable/clear not applied")
	}
}

func TestWebSearchKeenableOptionalKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	os.WriteFile(path, []byte("custom_section: keep-me\n"), 0600)
	server := mcp.NewServer(zap.NewNop())
	h := NewConfigHandler(path, &config.Config{}, server, nil, nil, nil, nil, zap.NewNop())
	r := gin.New()
	r.GET("/search", h.GetWebSearch)
	r.PUT("/search", h.UpdateWebSearch)
	call := func(method, body string, status int) string {
		t.Helper()
		w := httptest.NewRecorder()
		req := httptest.NewRequest(method, "/search", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)
		if w.Code != status {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	out := call("PUT", `{"enabled":true,"provider":"keenable","max_results":5,"timeout_seconds":30}`, 200)
	if !strings.Contains(out, `"keenable_key_set":false`) || h.webSearch.Config().Provider != "keenable" {
		t.Fatal(out)
	}
	out = call("PUT", `{"enabled":true,"provider":"keenable","keenable_api_key":"keenable-fixture","max_results":5,"timeout_seconds":30}`, 200)
	if strings.Contains(out, "keenable-fixture") || strings.Contains(call("GET", "", 200), "keenable-fixture") || !strings.Contains(out, `"keenable_key_set":true`) {
		t.Fatal("key exposed or not recorded")
	}
	call("PUT", `{"enabled":true,"provider":"keenable","keenable_api_key":"","max_results":5,"timeout_seconds":30}`, 200)
	if h.webSearch.Config().KeenableAPIKey != "keenable-fixture" {
		t.Fatal("blank key erased saved key")
	}
	raw, _ := os.ReadFile(path)
	var saved config.Config
	if yaml.Unmarshal(raw, &saved) != nil || saved.WebSearch.KeenableAPIKey != "keenable-fixture" || !strings.Contains(string(raw), "custom_section: keep-me") {
		t.Fatal("persistence lost fields")
	}
	call("PUT", `{"enabled":true,"provider":"keenable","clear_keys":["keenable"],"max_results":5,"timeout_seconds":30}`, 200)
	if h.webSearch.Config().KeenableAPIKey != "" {
		t.Fatal("key not cleared")
	}
}
