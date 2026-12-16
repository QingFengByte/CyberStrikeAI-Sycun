package multiagent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"cyberstrike-ai/internal/agent"
	"cyberstrike-ai/internal/agentruntime"
	"cyberstrike-ai/internal/config"
	"go.uber.org/zap"
)

func TestPiModelInstructionRoleCompatibility(t *testing.T) {
	for _, tc := range []struct {
		name, provider, url, profile, model, api string
		systemOnly                               bool
	}{
		{"gateway", "openai", "https://gateway.example/v1", "auto", "fixture", "openai-completions", true},
		{"deepseek gateway", "openai", "https://gateway.example/v1", "deepseek_compat", "fixture", "openai-completions", true},
		{"local", "openai_compatible", "http://localhost:8000/v1", "auto", "fixture", "openai-completions", true},
		{"official", "openai", "https://api.openai.com/v1/", "auto", "o3", "openai-completions", false},
		{"default endpoint", "openai", "", "auto", "o3", "openai-completions", false},
		{"official with deepseek profile", "openai", "https://api.openai.com/v1", "deepseek_compat", "fixture", "openai-completions", true},
		{"responses", "openai", "https://api.openai.com/v1", "auto", "gpt-6.1-sol", "openai-responses", false},
		{"anthropic", "claude", "https://api.anthropic.com", "auto", "fixture", "anthropic-messages", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			oa := config.OpenAIConfig{Provider: tc.provider, BaseURL: tc.url, Model: tc.model,
				Reasoning: config.OpenAIReasoningConfig{Mode: "on", Effort: "low", Profile: tc.profile}}
			model := piModelConfig(oa, nil, "")
			if model.API != tc.api || model.Thinking != "low" {
				t.Fatalf("unexpected API or thinking: %+v", model)
			}
			value, set := model.Compat["supportsDeveloperRole"]
			if tc.systemOnly && (!set || value != false) {
				t.Fatalf("compatible endpoint must explicitly use system messages: %+v", model.Compat)
			}
			if !tc.systemOnly && set {
				t.Fatalf("native protocol compatibility must remain SDK-controlled: %+v", model.Compat)
			}
		})
	}
}

func TestPiModelNativeVendorProtocols(t *testing.T) {
	for _, tc := range []struct {
		provider, api, baseURL string
	}{
		{"gemini", "google-generative-ai", "https://generativelanguage.googleapis.com/v1beta"},
		{"google", "google-generative-ai", "https://generativelanguage.googleapis.com/v1beta"},
		{"vertex", "google-vertex", "https://aiplatform.googleapis.com/v1"},
		{"google-vertex", "google-vertex", "https://aiplatform.googleapis.com/v1"},
		{"bedrock", "bedrock-converse-stream", "https://bedrock-runtime.us-east-1.amazonaws.com"},
		{"mistral", "mistral-conversations", "https://api.mistral.ai"},
		{"azure-responses", "azure-openai-responses", ""},
	} {
		t.Run(tc.provider, func(t *testing.T) {
			oa := config.OpenAIConfig{Provider: tc.provider, Model: "fixture", ContextProfile: "local_auto",
				Reasoning: config.OpenAIReasoningConfig{Mode: "on", Effort: "low", Profile: "deepseek_compat",
					ExtraRequestFields: map[string]any{"store": nil}}}
			model := piModelConfig(oa, nil, "")
			if model.API != tc.api || model.BaseURL != tc.baseURL {
				t.Fatalf("unexpected native mapping: %+v", model)
			}
			if len(model.Compat) != 0 {
				t.Fatalf("openai-completions compat leaked into %s: %v", tc.api, model.Compat)
			}
			if value, ok := model.ExtraFields["store"]; !ok || value != nil {
				t.Fatalf("configured extra fields were dropped: %v", model.ExtraFields)
			}
			if _, ok := oa.Reasoning.ExtraRequestFields["store"]; !ok {
				t.Fatal("channel config mutated")
			}
		})
	}
}

func TestPiModelNativeVendorKeepsConfiguredEndpoint(t *testing.T) {
	for _, provider := range []string{"gemini", "vertex", "bedrock", "mistral", "azure-responses"} {
		t.Run(provider, func(t *testing.T) {
			oa := config.OpenAIConfig{Provider: provider, Model: "fixture", BaseURL: "https://gateway.example/v1/"}
			if model := piModelConfig(oa, nil, ""); model.BaseURL != "https://gateway.example/v1" {
				t.Fatalf("configured endpoint was replaced: %+v", model)
			}
		})
	}
}

func TestPiCompatibleReasoningUsesSystemMessages(t *testing.T) {
	for _, profile := range []string{"auto", "deepseek_compat"} {
		for _, background := range []bool{false, true} {
			name := profile + "/agent"
			if background {
				name = profile + "/background"
			}
			t.Run(name, func(t *testing.T) {
				cfg := piTestConfig(t)
				cfg.OpenAI.Reasoning = config.OpenAIReasoningConfig{Mode: "on", Effort: "low", Profile: profile}
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					var body struct {
						Messages []struct {
							Role    string
							Content json.RawMessage
						}
						Effort   string `json:"reasoning_effort"`
						Thinking struct{ Type string }
					}
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						t.Error(err)
						http.Error(w, "invalid request", http.StatusBadRequest)
						return
					}
					for _, message := range body.Messages {
						if message.Role == "developer" {
							w.Header().Set("Content-Type", "application/json")
							w.WriteHeader(http.StatusBadRequest)
							_, _ = w.Write([]byte(`{"message":"developer is not one of ['system', 'assistant', 'user', 'tool', 'function']","type":"invalid_request_error","param":null,"code":"invalid_parameter_error"}`))
							return
						}
					}
					if len(body.Messages) == 0 || body.Messages[0].Role != "system" || !strings.Contains(string(body.Messages[0].Content), "instruction-role fixture") {
						t.Errorf("system instruction missing: %+v", body.Messages)
					}
					if body.Effort != "low" || (profile == "deepseek_compat" && body.Thinking.Type != "enabled") {
						t.Errorf("reasoning was not preserved: %+v", body)
					}
					piReply(w, "", "", nil, "role verified")
				}))
				defer server.Close()
				cfg.OpenAI.BaseURL = server.URL + "/v1"
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				if background {
					message, _, err := CompleteBackgroundStepWithRuntime(ctx, cfg.AgentRuntime, cfg.OpenAI,
						[]agent.ChatMessage{{Role: "system", Content: "instruction-role fixture"}, {Role: "user", Content: "Say ok"}}, nil, 1024, zap.NewNop())
					if err != nil || message == nil || message.Content != "role verified" {
						t.Fatalf("message=%+v err=%v", message, err)
					}
				} else {
					result, err := RunSingleAgent(ctx, cfg, &cfg.MultiAgent, piTestAgent(cfg, nil), nil, zap.NewNop(), "", "", "Say ok", nil, nil, nil, nil, "instruction-role fixture")
					if err != nil || result == nil || result.Response != "role verified" || result.RuntimeStatus != "completed" {
						t.Fatalf("result=%+v err=%v", result, err)
					}
				}
			})
		}
	}
}

func TestPiOpenRouterModelConfigAndStructuredRefusal(t *testing.T) {
	oa := config.OpenAIConfig{
		Provider: "openrouter",
		Model:    "thinkingmachines/inkling-2-mini",
		Reasoning: config.OpenAIReasoningConfig{
			Mode:    "on",
			Effort:  "minimal",
			Profile: "openai_compat",
		},
	}
	model := piModelConfig(oa, nil, "")
	if model.BaseURL != "https://openrouter.ai/api/v1" || model.Thinking != "minimal" {
		t.Fatalf("unexpected OpenRouter model config: %+v", model)
	}
	if _, dup := model.ExtraFields["reasoning_effort"]; dup {
		t.Fatalf("OpenRouter extraFields must omit conflicting reasoning_effort: %+v", model.ExtraFields)
	}

	cfg := piTestConfig(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		_, _ = w.Write([]byte("data: {\"id\":\"ref-1\",\"object\":\"chat.completion.chunk\",\"model\":\"fixture\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"refusal\":\"Safety policy declined this request.\"},\"finish_reason\":null}]}\n\n"))
		_, _ = w.Write([]byte("data: {\"id\":\"ref-1\",\"object\":\"chat.completion.chunk\",\"model\":\"fixture\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n"))
		_, _ = w.Write([]byte("data: [DONE]\n\n"))
	}))
	defer server.Close()
	cfg.OpenAI.BaseURL = server.URL + "/v1"
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	result, err := RunSingleAgent(ctx, cfg, &cfg.MultiAgent, piTestAgent(cfg, nil), nil, zap.NewNop(), "", "", "Pen test exampleurl.com", nil, nil, nil, nil, "")
	if err != nil || result == nil || result.Response != "Safety policy declined this request." {
		t.Fatalf("expected structured refusal text preserved in RunResult, got result=%+v err=%v", result, err)
	}
}

func TestPiNativeReasoningWirePayloads(t *testing.T) {
	cases := []struct {
		name       string
		profile    string
		mode       string
		effort     string
		extra      map[string]any
		checkField func(t *testing.T, body map[string]any)
	}{
		{
			name:    "openai_compat xhigh passthrough",
			profile: "openai_compat",
			mode:    "on",
			effort:  "xhigh",
			extra:   map[string]any{"vendor_option": true},
			checkField: func(t *testing.T, body map[string]any) {
				if body["reasoning_effort"] != "xhigh" || body["vendor_option"] != true {
					t.Errorf("want reasoning_effort=xhigh and vendor_option=true, got %+v", body)
				}
				if _, ok := body["thinking"]; ok {
					t.Errorf("unexpected thinking object on openai_compat: %+v", body["thinking"])
				}
			},
		},
		{
			name:    "openai_compat max passthrough",
			profile: "openai_compat",
			mode:    "on",
			effort:  "max",
			checkField: func(t *testing.T, body map[string]any) {
				if body["reasoning_effort"] != "max" {
					t.Errorf("want reasoning_effort=max, got %v", body["reasoning_effort"])
				}
			},
		},
		{
			name:    "deepseek auto without effort leaves server default",
			profile: "deepseek_compat",
			mode:    "auto",
			effort:  "",
			checkField: func(t *testing.T, body map[string]any) {
				if _, ok := body["thinking"]; ok {
					t.Errorf("auto without effort must omit thinking, got %+v", body["thinking"])
				}
				if _, ok := body["reasoning_effort"]; ok {
					t.Errorf("auto without effort must omit reasoning_effort, got %+v", body["reasoning_effort"])
				}
			},
		},
		{
			name:    "deepseek off sends native disabled",
			profile: "deepseek_compat",
			mode:    "off",
			effort:  "high",
			checkField: func(t *testing.T, body map[string]any) {
				th, _ := body["thinking"].(map[string]any)
				if th["type"] != "disabled" {
					t.Errorf("want thinking.type=disabled, got %+v", body["thinking"])
				}
				if _, ok := body["reasoning_effort"]; ok {
					t.Errorf("off must omit reasoning_effort on deepseek, got %+v", body["reasoning_effort"])
				}
			},
		},
		{
			name:    "qwen_compat on",
			profile: "qwen_compat",
			mode:    "on",
			effort:  "high",
			checkField: func(t *testing.T, body map[string]any) {
				if body["enable_thinking"] != true || body["reasoning_effort"] != "high" {
					t.Errorf("want enable_thinking=true and reasoning_effort=high, got %+v", body)
				}
			},
		},
		{
			name:    "qwen_compat off",
			profile: "qwen_compat",
			mode:    "off",
			effort:  "high",
			checkField: func(t *testing.T, body map[string]any) {
				if body["enable_thinking"] != false {
					t.Errorf("want enable_thinking=false, got %+v", body["enable_thinking"])
				}
				if _, ok := body["reasoning_effort"]; ok {
					t.Errorf("unexpected reasoning_effort when off: %+v", body["reasoning_effort"])
				}
			},
		},
		{
			name:    "zai_compat on",
			profile: "zai_compat",
			mode:    "on",
			effort:  "high",
			checkField: func(t *testing.T, body map[string]any) {
				th, _ := body["thinking"].(map[string]any)
				if th["type"] != "enabled" {
					t.Errorf("want zai thinking.type=enabled, got %+v", body["thinking"])
				}
			},
		},
		{
			name:    "openrouter on xhigh",
			profile: "openrouter",
			mode:    "on",
			effort:  "xhigh",
			checkField: func(t *testing.T, body map[string]any) {
				r, _ := body["reasoning"].(map[string]any)
				if r["effort"] != "xhigh" {
					t.Errorf("want openrouter reasoning.effort=xhigh, got %+v", body["reasoning"])
				}
			},
		},
		{
			name:    "output_config_effort without stray reasoning_effort",
			profile: "output_config_effort",
			mode:    "on",
			effort:  "high",
			checkField: func(t *testing.T, body map[string]any) {
				oc, _ := body["output_config"].(map[string]any)
				if oc["effort"] != "high" {
					t.Errorf("want output_config.effort=high, got %+v", body["output_config"])
				}
				if _, ok := body["reasoning_effort"]; ok {
					t.Errorf("output_config_effort must not also emit reasoning_effort: %+v", body["reasoning_effort"])
				}
			},
		},
	}

	for _, tc := range cases {
		for _, background := range []bool{false, true} {
			label := tc.name + "/agent"
			if background {
				label = tc.name + "/background"
			}
			t.Run(label, func(t *testing.T) {
				cfg := piTestConfig(t)
				cfg.OpenAI.Reasoning = config.OpenAIReasoningConfig{
					Mode:               tc.mode,
					Effort:             tc.effort,
					Profile:            tc.profile,
					ExtraRequestFields: tc.extra,
				}
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					var body map[string]any
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						t.Error(err)
						http.Error(w, "invalid request", http.StatusBadRequest)
						return
					}
					tc.checkField(t, body)
					piReply(w, "", "", nil, "wire ok")
				}))
				defer server.Close()
				cfg.OpenAI.BaseURL = server.URL + "/v1"
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				if background {
					msg, _, err := CompleteBackgroundStepWithRuntime(ctx, cfg.AgentRuntime, cfg.OpenAI,
						[]agent.ChatMessage{{Role: "system", Content: "test"}, {Role: "user", Content: "ok"}}, nil, 1024, zap.NewNop())
					if err != nil || msg == nil || msg.Content != "wire ok" {
						t.Fatalf("msg=%+v err=%v", msg, err)
					}
				} else {
					res, err := RunSingleAgent(ctx, cfg, &cfg.MultiAgent, piTestAgent(cfg, nil), nil, zap.NewNop(), "", "", "ok", nil, nil, nil, nil, "test")
					if err != nil || res == nil || res.Response != "wire ok" {
						t.Fatalf("res=%+v err=%v", res, err)
					}
				}
			})
		}
	}
}

func TestRunSingleAgentFailsOverBetweenSameModelMultiAccountKeysAndEmitsFailoverNote(t *testing.T) {
	t.Cleanup(agentruntime.CloseIdleWorkers)
	cfg := piTestConfig(t)

	var key1Hits, key2Hits int
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if auth == "Bearer sk-account-1" {
			key1Hits++
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":{"code":"insufficient_quota","message":"Account 1 quota exhausted"}}`))
			return
		}
		if auth == "Bearer sk-account-2" {
			key2Hits++
			piReply(w, "", "", nil, "answered by backup key")
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer gateway.Close()

	cfg.AI = config.AIConfig{
		DefaultChannel: "acct-1",
		Channels: map[string]config.AIChannelConfig{
			"acct-1": {
				Name:     "主账号",
				Provider: "openai_compatible",
				BaseURL:  gateway.URL + "/v1",
				APIKey:   "sk-account-1",
				Model:    "deepseek-chat",
			},
			"acct-2": {
				Name:     "备用账号二",
				Provider: "openai_compatible",
				BaseURL:  gateway.URL + "/v1",
				APIKey:   "sk-account-2",
				Model:    "deepseek-chat",
			},
		},
	}
	cfg.ApplyDefaultAIChannel()
	cfg.MultiAgent.Skills.Disable = true
	cfg.MultiAgent.Runtime.ModelFailoverChannels = []string{"stale-deleted-channel", "备用账号二"}
	cfg.MultiAgent.Runtime.ModelRetryMaxBackoffSec = 1

	var failoverNotes []string
	progress := func(kind, text string, _ interface{}) {
		if kind == "pi_model_failover" {
			failoverNotes = append(failoverNotes, text)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	res, err := RunSingleAgent(ctx, cfg, &cfg.MultiAgent, piTestAgent(cfg, nil), nil, zap.NewNop(), "", "", "Say ok", nil, nil, progress, nil, "")
	if err != nil {
		t.Fatalf("expected failover to second API key on same model/baseURL, got err: %v", err)
	}
	if res == nil || res.Response != "answered by backup key" {
		t.Fatalf("unexpected response: %+v", res)
	}
	if key1Hits != 1 || key2Hits != 1 {
		t.Fatalf("expected key1Hits=1 key2Hits=1, got key1=%d key2=%d", key1Hits, key2Hits)
	}
	if len(failoverNotes) != 1 || !strings.Contains(failoverNotes[0], "备用账号二") {
		t.Fatalf("expected pi_model_failover progress event naming 备用账号二, got: %#v", failoverNotes)
	}
}
