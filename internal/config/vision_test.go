package config

import "testing"

func TestVisionConfig_OpenAICfgEffective_fallbackToMain(t *testing.T) {
	main := OpenAIConfig{
		APIKey:   "main-key",
		BaseURL:  "https://main.example/v1",
		Model:    "main-model",
		Provider: "openai",
	}
	v := VisionConfig{Model: "qwen-vl-max"}
	out := v.OpenAICfgEffective(main)
	if out.APIKey != main.APIKey || out.BaseURL != main.BaseURL || out.Provider != main.Provider {
		t.Fatalf("expected openai fallback, got key=%q url=%q provider=%q", out.APIKey, out.BaseURL, out.Provider)
	}
	if out.Model != "qwen-vl-max" {
		t.Fatalf("model: %s", out.Model)
	}
}

func TestVisionConfig_OpenAICfgEffective(t *testing.T) {
	main := OpenAIConfig{
		APIKey:    "main-key",
		BaseURL:   "https://main.example/v1",
		Model:     "main-model",
		Provider:  "openai",
		Reasoning: OpenAIReasoningConfig{Mode: "on"},
	}
	v := VisionConfig{
		Model:    "vl-model",
		APIKey:   "vl-key",
		BaseURL:  "https://vl.example/v1",
		Provider: "claude",
	}
	out := v.OpenAICfgEffective(main)
	if out.APIKey != "vl-key" || out.BaseURL != "https://vl.example/v1" || out.Model != "vl-model" {
		t.Fatalf("unexpected merge: %+v", out)
	}
	if out.Provider != "claude" {
		t.Fatalf("provider: %s", out.Provider)
	}
	if out.Reasoning.Mode != "off" {
		t.Fatalf("reasoning should be off for vision, got %s", out.Reasoning.Mode)
	}
}

func TestVisionConfig_Ready(t *testing.T) {
	if (VisionConfig{Enabled: true, Model: "x"}).Ready() != true {
		t.Fatal("expected ready")
	}
	if (VisionConfig{Enabled: true}).Ready() != false {
		t.Fatal("expected not ready without model")
	}
}

func TestConfig_VisionChannelReuseAndHeaderBoundary(t *testing.T) {
	cfg := &Config{
		AI: AIConfig{
			DefaultChannel: "deepseek",
			Channels: map[string]AIChannelConfig{
				"deepseek": {
					Name:     "DeepSeek",
					Provider: "openai_compatible",
					BaseURL:  "https://api.deepseek.com/v1",
					APIKey:   "sk-ds",
					Model:    "deepseek-chat",
					Headers:  map[string]string{"X-DS": "ds-secret"},
				},
				"minimax": {
					Name:          "MiniMax",
					Provider:      "openai_compatible",
					BaseURL:       "https://api.minimaxi.com/v1",
					APIKey:        "sk-mm",
					Model:         "MiniMax-VL-01",
					ImageInput:    "disabled",
					ContextWindow: 200000,
					Headers:       map[string]string{"X-MM": "mm-secret"},
				},
			},
		},
		Vision: VisionConfig{
			Enabled:   true,
			ChannelID: "minimax",
		},
	}

	if !cfg.VisionReady() {
		t.Fatal("expected VisionReady when inheriting model from minimax channel")
	}
	oa, ok := cfg.VisionOpenAIConfig()
	if !ok {
		t.Fatal("expected VisionOpenAIConfig ok")
	}
	if oa.BaseURL != "https://api.minimaxi.com/v1" || oa.APIKey != "sk-mm" || oa.Model != "MiniMax-VL-01" {
		t.Fatalf("unexpected inherited channel config: %+v", oa)
	}
	if oa.Headers["X-MM"] != "mm-secret" {
		t.Fatalf("expected minimax headers inherited, got %v", oa.Headers)
	}
	if oa.ImageInput != "enabled" {
		t.Fatalf("expected ImageInput enabled for vision call, got %q", oa.ImageInput)
	}

	// Overriding only the model keeps channel headers/credentials but clears the text model's manual context window.
	cfg.Vision.Model = "MiniMax-M4"
	oa, ok = cfg.VisionOpenAIConfig()
	if !ok || oa.Model != "MiniMax-M4" || oa.Headers["X-MM"] != "mm-secret" || oa.ContextWindow != 0 {
		t.Fatalf("unexpected model-override merge: %+v", oa)
	}

	// Overriding BaseURL or APIKey creates a separate credential boundary and must not leak channel headers.
	cfg.Vision.BaseURL = "https://other.example/v1"
	cfg.Vision.APIKey = "sk-other"
	oa, ok = cfg.VisionOpenAIConfig()
	if !ok || len(oa.Headers) != 0 {
		t.Fatalf("expected headers cleared across custom endpoint boundary, got %v", oa.Headers)
	}

	// Pointing vision.channel_id at a non-existent channel must fail closed instead of silently hitting deepseek.
	cfg.Vision = VisionConfig{Enabled: true, ChannelID: "missing-channel"}
	if cfg.VisionReady() {
		t.Fatal("expected VisionReady false when explicit channel_id is missing")
	}
	if _, ok := cfg.VisionOpenAIConfig(); ok {
		t.Fatal("expected VisionOpenAIConfig false when explicit channel_id is missing")
	}
}
