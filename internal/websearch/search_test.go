package websearch

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"

	"cyberstrike-ai/internal/config"
	"cyberstrike-ai/internal/mcp"
	"cyberstrike-ai/internal/mcp/builtin"
	"go.uber.org/zap"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestProviderContracts(t *testing.T) {
	for _, provider := range []string{"duckduckgo", "brave", "tavily", "deepseek"} {
		t.Run(provider, func(t *testing.T) {
			cfg := Normalize(config.WebSearchConfig{Enabled: true, Provider: provider, BraveAPIKey: "brave-secret", TavilyAPIKey: "tavily-secret", DeepSeekAPIKey: "search-secret"})
			client := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
				var raw string
				if provider == "duckduckgo" {
					if r.URL.Host != "html.duckduckgo.com" || r.URL.Query().Get("q") != "安全 & docs" {
						t.Fatal(r.URL)
					}
					raw = `<div class="result"><a class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com%2Fdoc">Official <b>docs</b></a><a class="result__snippet">Summary</a></div>`
				} else if provider == "brave" {
					if r.Header.Get("X-Subscription-Token") != "brave-secret" || r.URL.Host != "api.search.brave.com" || r.URL.Query().Get("count") != "2" {
						t.Fatal("invalid Brave request")
					}
					raw = `{"web":{"results":[{"title":"Official docs","url":"https://example.com/doc","description":"Summary"}]}}`
				} else {
					var body map[string]interface{}
					json.NewDecoder(r.Body).Decode(&body)
					if body["query"] != "安全 & docs" || r.Method != "POST" {
						t.Fatal(body)
					}
					if provider == "tavily" {
						if r.URL.String() != "https://api.tavily.com/search" || body["max_results"] != float64(2) || body["include_raw_content"] != false || r.Header.Get("Authorization") != "Bearer tavily-secret" {
							t.Fatal("invalid Tavily request")
						}
						raw = `{"results":[{"title":"Official docs","url":"https://example.com/doc","content":"Summary"}]}`
					} else {
						if r.URL.String() != "https://api.deepseek.com/v1/tools/search" || body["count"] != float64(2) || body["need_content"] != false || r.Header.Get("Authorization") != "Bearer search-secret" {
							t.Fatal("invalid DeepSeek request")
						}
						raw = `{"results":[{"title":"Official docs","url":"https://example.com/doc","snippet":"Summary"}]}`
					}
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(raw)), Header: make(http.Header)}, nil
			})}
			result, err := search(context.Background(), cfg, "安全 & docs", 2, client)
			if err != nil || len(result.Results) != 1 || result.Results[0].Title != "Official docs" || result.Results[0].Snippet != "Summary" || result.Results[0].URL != "https://example.com/doc" {
				t.Fatalf("%+v %v", result, err)
			}
		})
	}
}
func TestKeenableProvider(t *testing.T) {
	for _, tt := range []struct {
		name, key, endpoint string
	}{
		{"keyed", "keenable-secret", "https://api.keenable.ai/v1/search"},
		{"keyless", "", "https://api.keenable.ai/v1/search/public"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Normalize(config.WebSearchConfig{
				Enabled:        true,
				Provider:       "keenable",
				KeenableAPIKey: tt.key,
				BraveAPIKey:    "brave-secret",
				TavilyAPIKey:   "tavily-secret",
			})
			client := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
				var body map[string]interface{}
				json.NewDecoder(r.Body).Decode(&body)
				if r.Method != http.MethodPost || r.URL.String() != tt.endpoint || body["query"] != "安全 & docs" || body["max_results"] != float64(2) {
					t.Fatalf("invalid Keenable request %s %s %v", r.Method, r.URL, body)
				}
				if _, found := body["count"]; found {
					t.Fatal("Keenable expects max_results, not count")
				}
				if r.Header.Get("Authorization") != "" || r.Header.Get("X-Subscription-Token") != "" {
					t.Fatal("foreign credential header sent to Keenable")
				}
				if tt.key != "" && (r.Header.Get("X-API-Key") != tt.key || r.Header.Get("X-Keenable-Title") != "") {
					t.Fatal("keyed request must send X-API-Key only")
				}
				if tt.key == "" && (r.Header.Get("X-API-Key") != "" || r.Header.Get("X-Keenable-Title") != "CyberStrikeAI") {
					t.Fatal("keyless request must send X-Keenable-Title and no key")
				}
				raw := `{"query":"q","results":[{"title":"Official docs","url":"https://example.com/doc","snippet":"Summary"}]}`
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(raw)), Header: make(http.Header)}, nil
			})}
			result, err := search(context.Background(), cfg, "安全 & docs", 2, client)
			if err != nil || result.Provider != "keenable" || len(result.Results) != 1 || result.Results[0].Title != "Official docs" || result.Results[0].Snippet != "Summary" || result.Results[0].URL != "https://example.com/doc" {
				t.Fatalf("%+v %v", result, err)
			}
		})
	}
	if err := Validate(config.WebSearchConfig{Enabled: true, Provider: "keenable"}); err != nil {
		t.Fatalf("keyless Keenable rejected: %v", err)
	}
	for _, provider := range []string{"brave", "tavily", "deepseek"} {
		if Validate(config.WebSearchConfig{Enabled: true, Provider: provider}) == nil {
			t.Fatalf("%s accepted without key", provider)
		}
	}
	if got := Normalize(config.WebSearchConfig{}).Provider; got != "duckduckgo" {
		t.Fatalf("default provider changed to %q", got)
	}
}
func TestFailuresAndSanitization(t *testing.T) {
	cfg := Normalize(config.WebSearchConfig{Enabled: true, Provider: "deepseek", DeepSeekAPIKey: "never-expose-this"})
	for _, tt := range []struct {
		name, body string
		status     int
		fail       bool
		count      int
	}{
		{"unauthorized", `never-expose-this`, 401, true, 0},
		{"provider error", `{"error":"never-expose-this"}`, 200, true, 0},
		{"malformed", `<html>challenge</html>`, 200, true, 0},
		{"missing results", `{}`, 200, true, 0},
		{"null results", `{"results":null}`, 200, true, 0},
		{"empty", `{"results":[]}`, 200, false, 0},
		{"filter URLs", `{"results":[{"url":"javascript:alert(1)"},{"url":"https://user:pass@example.com"},{"url":"https://example.com","title":"<b>Docs</b>"},{"url":"https://example.com"}]}`, 200, false, 1},
		{"too large", strings.Repeat("x", maxResponseBytes+1), 200, true, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			client := &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: tt.status, Body: io.NopCloser(strings.NewReader(tt.body))}, nil
			})}
			r, e := search(context.Background(), cfg, "query", 2, client)
			if (e != nil) != tt.fail {
				t.Fatalf("%v", e)
			}
			if e != nil && strings.Contains(e.Error(), cfg.DeepSeekAPIKey) {
				t.Fatal("secret leaked")
			}
			if e == nil && len(r.Results) != tt.count {
				t.Fatal(r)
			}
		})
	}
	for _, q := range []string{" ", strings.Repeat("中", 129)} {
		if _, e := search(context.Background(), cfg, q, 1, nil); e == nil {
			t.Fatal("invalid query accepted")
		}
	}
	for _, raw := range []string{`<form id="challenge-form"></form>`, `<html>unexpected page</html>`} {
		if _, e := parseDuckDuckGo([]byte(raw)); e == nil {
			t.Fatal("challenge accepted")
		}
	}
	if r, e := parseDuckDuckGo([]byte(`<div class="no-results">None</div>`)); e != nil || len(r) != 0 {
		t.Fatal(r, e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := Search(ctx, cfg, "query", 1); e != context.Canceled {
		t.Fatalf("cancellation: %v", e)
	}
}
func TestGlobalSwitchAndConcurrentConfiguration(t *testing.T) {
	s := New(config.WebSearchConfig{})
	server := mcp.NewServer(zap.NewNop())
	s.Register(server)
	if len(server.GetAllTools()) != 0 {
		t.Fatal("disabled search registered")
	}
	s.Configure(config.WebSearchConfig{Enabled: true})
	s.Register(server)
	if len(server.GetAllTools()) != 1 {
		t.Fatal("enabled search unavailable")
	}
	s.Configure(config.WebSearchConfig{}) // A stale catalog must still reject invocation.
	r, _, e := server.CallTool(context.Background(), builtin.ToolWebSearch, map[string]interface{}{"query": "query"})
	if e != nil || r == nil || !r.IsError {
		t.Fatalf("disabled call: %+v %v", r, e)
	}
	s.Register(server)
	if len(server.GetAllTools()) != 0 {
		t.Fatal("disabled search still visible")
	}
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				s.Configure(config.WebSearchConfig{Enabled: j%2 == 0})
				_ = s.Config()
			}
		}()
	}
	wg.Wait()
}
func TestValidate(t *testing.T) {
	for _, c := range []config.WebSearchConfig{{Provider: "unknown"}, {Enabled: true, Provider: "brave"}, {MaxResults: 11}, {TimeoutSeconds: -1}, {ProxyURL: "file:///tmp/socket"}, {ProxyURL: "http://host/path"}} {
		if Validate(c) == nil {
			t.Fatalf("accepted %+v", c)
		}
	}
	for _, proxy := range []string{"", "http://user:pass@localhost:8080", "https://localhost:8080", "socks5://localhost:1080", "socks5h://localhost:1080"} {
		if e := Validate(config.WebSearchConfig{ProxyURL: proxy}); e != nil {
			t.Fatal(e)
		}
	}
}

// Opt-in smoke test: no API keys or persisted configuration are needed.
func TestLiveDuckDuckGo(t *testing.T) {
	if os.Getenv("CSAI_WEB_SEARCH_LIVE") != "1" {
		t.Skip("set CSAI_WEB_SEARCH_LIVE=1 to run a real public search")
	}
	result, err := Search(context.Background(), Normalize(config.WebSearchConfig{Enabled: true, ProxyURL: os.Getenv("CSAI_WEB_SEARCH_PROXY")}), "CyberStrikeAI github", 3)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("provider=%s results=%d", result.Provider, len(result.Results))
	if len(result.Results) == 0 {
		t.Fatal("smoke query returned no results")
	}
}
