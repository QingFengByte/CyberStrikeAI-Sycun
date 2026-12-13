package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"cyberstrike-ai/internal/config"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

func TestConnectionProbeProviderErrorInOKResponse(t *testing.T) {
	const reply = `{"id":"completion","model":"resolved-model","choices":[{"message":{"role":"assistant","content":"Hi"}}]`
	for _, tc := range []struct {
		name      string
		body      string
		wantError string
	}{
		{"error without choices", `{"id":"generation","error":{"code":503,"message":"Provider unavailable","metadata":{"raw":"private detail"}}}`, "Provider unavailable"},
		{"error alongside choices", reply + `,"error":{"message":"Generation failed"}}`, "Generation failed"},
		{"error without message", `{"error":{"code":503}}`, "provider returned an error"},
		{"choice error object", `{"id":"generation","model":"resolved-model","choices":[{"error":{"code":502,"message":"Upstream provider crashed","metadata":{"raw":"private detail"}}}]}`, "Upstream provider crashed"},
		{"finish_reason error with partial text", `{"id":"generation","model":"resolved-model","choices":[{"finish_reason":"error","message":{"role":"assistant","content":"partial"}}]}`, "finish_reason=error"},
		{"empty choice without message", `{"id":"generation","model":"resolved-model","choices":[{}]}`, "choices[0].message"},
		{"content_filter finish reason", `{"id":"generation","model":"resolved-model","choices":[{"finish_reason":"content_filter","message":{"role":"assistant","content":""}}]}`, "content_filter"},
		{"structured refusal", `{"id":"generation","model":"resolved-model","choices":[{"finish_reason":"stop","message":{"role":"assistant","refusal":"Safety policy declined probe"}}]}`, "Safety policy declined probe"},
		{"reasoning-only short completion", `{"id":"generation","model":"resolved-model","choices":[{"finish_reason":"length","message":{"role":"assistant","content":null,"reasoning_content":"Thinking..."}}]}`, ""},
		{"successful completion", reply + `,"error":null}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mux := http.NewServeMux()
			mux.HandleFunc("/v1/chat/completions", func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(tc.body))
			})
			srv := httptest.NewServer(mux)
			defer srv.Close()

			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			body := `{"base_url":"` + srv.URL + `/v1","api_key":"fixture","model":"example/requested-model"}`
			c.Request = httptest.NewRequest(http.MethodPost, "/api/config/test-openai", strings.NewReader(body))
			h := &ConfigHandler{config: &config.Config{}, logger: zap.NewNop()}
			h.TestOpenAI(c)

			var result struct {
				Success bool
				Error   string
				Model   string
			}
			if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if w.Code != http.StatusOK || result.Success != (tc.wantError == "") {
				t.Fatalf("unexpected probe result: %d %s", w.Code, w.Body.String())
			}
			if tc.wantError == "" {
				if result.Model != "resolved-model" || result.Error != "" {
					t.Fatalf("unexpected success details: %+v", result)
				}
				return
			}
			if !strings.Contains(result.Error, tc.wantError) || (tc.wantError != "choices[0].message" && !strings.Contains(result.Error, "example/requested-model")) || strings.Contains(w.Body.String(), "private detail") {
				t.Errorf("unexpected provider error: %s", w.Body.String())
			}
		})
	}
}

func TestDetectContextReportsFailureWhenMetadataEndpointsFail(t *testing.T) {
	t.Run("all metadata endpoints return 503", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "service unavailable", http.StatusServiceUnavailable)
		}))
		defer srv.Close()

		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		body := `{"base_url":"` + srv.URL + `/v1","api_key":"fixture","model":"example/model","context_window":1048576}`
		c.Request = httptest.NewRequest(http.MethodPost, "/api/config/detect-context", strings.NewReader(body))
		h := &ConfigHandler{config: &config.Config{}, logger: zap.NewNop()}
		h.DetectContext(c)

		var result struct {
			Success    bool   `json:"success"`
			Error      string `json:"error"`
			StatusCode int    `json:"status_code"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		if w.Code != http.StatusOK || result.Success || result.StatusCode != http.StatusServiceUnavailable || !strings.Contains(result.Error, "HTTP 503") {
			t.Fatalf("expected detect-context failure for HTTP 503, got: %d %s", w.Code, w.Body.String())
		}
	})

	t.Run("models endpoint reachable without window keeps unknown warning", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/models" {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"data":[{"id":"example/model"}]}`))
				return
			}
			http.NotFound(w, r)
		}))
		defer srv.Close()

		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		body := `{"base_url":"` + srv.URL + `/v1","api_key":"fixture","model":"example/model","context_window":1048576}`
		c.Request = httptest.NewRequest(http.MethodPost, "/api/config/detect-context", strings.NewReader(body))
		h := &ConfigHandler{config: &config.Config{}, logger: zap.NewNop()}
		h.DetectContext(c)

		var result struct {
			Success         bool     `json:"success"`
			ContextWindow   int      `json:"context_window"`
			ContextWarnings []string `json:"context_warnings"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		if !result.Success || result.ContextWindow != 0 {
			t.Fatalf("unexpected detect-context response: %s", w.Body.String())
		}
		found := false
		for _, code := range result.ContextWarnings {
			if code == "context_window_unknown" {
				found = true
			}
		}
		if !found {
			t.Fatalf("expected context_window_unknown warning to be preserved on detect-context, got %s", w.Body.String())
		}
	})
}
