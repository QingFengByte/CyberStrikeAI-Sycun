package reasoning

import (
	"reflect"
	"testing"

	"cyberstrike-ai/internal/config"
)

var reasoningPayloadKeysForTest = []string{
	"thinking",
	"reasoning_effort",
	"output_config",
	"reasoning",
	"enable_thinking",
	"chat_template_kwargs",
	"chat_template_args",
}

func TestEffortStringForAPI_passthrough(t *testing.T) {
	cases := map[string]string{
		"max":    "max",
		"xhigh":  "xhigh",
		"HIGH":   "high",
		"Medium": "medium",
	}
	for in, want := range cases {
		if got := effortStringForAPI(in); got != want {
			t.Fatalf("%q -> %q, want %q", in, got, want)
		}
	}
}

func TestNormalizeEffort_maxAndXhigh(t *testing.T) {
	if normalizeEffort("minimal") != "minimal" {
		t.Fatal("minimal not accepted")
	}
	if normalizeEffort("xhigh") != "xhigh" {
		t.Fatal("xhigh not accepted")
	}
	if normalizeEffort("max") != "max" {
		t.Fatal("max not accepted")
	}
}

func TestProviderExtraFields_openRouterOmitsTopLevelReasoningEffort(t *testing.T) {
	oa := &config.OpenAIConfig{
		Provider: "openai_compatible",
		BaseURL:  "https://openrouter.ai/api/v1",
		Model:    "thinkingmachines/inkling-2-mini",
		Reasoning: config.OpenAIReasoningConfig{
			Profile: "openai_compat",
			Mode:    "on",
			Effort:  "minimal",
			ExtraRequestFields: map[string]interface{}{
				"vendor_option": true,
			},
		},
	}
	if got := ThinkingLevel(oa, nil); got != "minimal" {
		t.Fatalf("ThinkingLevel=%q, want minimal", got)
	}
	if rc := Resolve(oa, nil); rc.ThinkingFormat != "openrouter" || !rc.Reasoning || rc.Thinking != "minimal" {
		t.Fatalf("Resolve()=%+v, want openrouter/minimal", rc)
	}
	got := ProviderExtraFields(oa, nil)
	if _, exists := got["reasoning_effort"]; exists {
		t.Fatalf("OpenRouter must not receive duplicate top-level reasoning_effort: %#v", got)
	}
	if got["vendor_option"] != true {
		t.Fatalf("vendor option not preserved: %#v", got)
	}
}

func TestResolve_piNativeReasoningMatrix(t *testing.T) {
	cases := []struct {
		name   string
		oa     config.OpenAIConfig
		client *ClientIntent
		want   NativeConfig
	}{
		{
			name: "deepseek auto without effort leaves server default",
			oa: config.OpenAIConfig{
				BaseURL:   "https://api.deepseek.com/v1",
				Model:     "deepseek-flash",
				Reasoning: config.OpenAIReasoningConfig{Mode: "auto", Profile: "auto"},
			},
			want: NativeConfig{Thinking: "off", Reasoning: false, ThinkingFormat: "deepseek"},
		},
		{
			name: "deepseek auto with explicit effort enables native reasoning",
			oa: config.OpenAIConfig{
				BaseURL:   "https://api.deepseek.com/v1",
				Model:     "deepseek-flash",
				Reasoning: config.OpenAIReasoningConfig{Mode: "auto", Effort: "low", Profile: "deepseek"},
			},
			want: NativeConfig{Thinking: "low", Reasoning: true, ThinkingFormat: "deepseek"},
		},
		{
			name: "deepseek off enables explicit Pi disable",
			oa: config.OpenAIConfig{
				Model:     "deepseek-flash",
				Reasoning: config.OpenAIReasoningConfig{Mode: "off", Effort: "high", Profile: "deepseek_compat"},
			},
			want: NativeConfig{Thinking: "off", Reasoning: true, ThinkingFormat: "deepseek"},
		},
		{
			name: "openai compat on xhigh passes through to Pi",
			oa: config.OpenAIConfig{
				Model:     "gpt-5.6-sol",
				Reasoning: config.OpenAIReasoningConfig{Mode: "on", Effort: "xhigh", Profile: "openai_compat"},
			},
			want: NativeConfig{Thinking: "xhigh", Reasoning: true, ThinkingFormat: "openai"},
		},
		{
			name: "official openai none-capable model maps off to none",
			oa: config.OpenAIConfig{
				Provider:  "openai",
				BaseURL:   "https://api.openai.com/v1",
				Model:     "gpt-5.6-sol",
				Reasoning: config.OpenAIReasoningConfig{Mode: "off", Effort: "high", Profile: "auto"},
			},
			want: NativeConfig{Thinking: "off", Reasoning: true, OffEffort: "none", ThinkingFormat: ""},
		},
		{
			name: "official openai none-capable model accepts client effort=none",
			oa: config.OpenAIConfig{
				Provider:  "openai",
				BaseURL:   "https://api.openai.com/v1",
				Model:     "gpt-5.6-sol",
				Reasoning: config.OpenAIReasoningConfig{Mode: "on", Effort: "high"},
			},
			client: &ClientIntent{Effort: "none"},
			want:   NativeConfig{Thinking: "off", Reasoning: true, OffEffort: "none", ThinkingFormat: ""},
		},
		{
			name: "generic openai compat off omits reasoning",
			oa: config.OpenAIConfig{
				Provider:  "openai_compatible",
				BaseURL:   "http://gateway.example:8000/v1",
				Model:     "deepseek-v4-flash-0731",
				Reasoning: config.OpenAIReasoningConfig{Mode: "off", Effort: "high", Profile: "openai_compat"},
			},
			want: NativeConfig{Thinking: "off", Reasoning: false, ThinkingFormat: "openai"},
		},
		{
			name: "qwen compat off emits enable_thinking=false via Pi",
			oa: config.OpenAIConfig{
				BaseURL:   "https://dashscope.aliyuncs.com/compatible-mode/v1",
				Model:     "qwen-plus",
				Reasoning: config.OpenAIReasoningConfig{Mode: "off", Profile: "qwen_compat"},
			},
			want: NativeConfig{Thinking: "off", Reasoning: true, ThinkingFormat: "qwen"},
		},
		{
			name: "zai auto URL detection enables explicit off",
			oa: config.OpenAIConfig{
				BaseURL:   "https://open.bigmodel.cn/api/paas/v4",
				Model:     "glm-5",
				Reasoning: config.OpenAIReasoningConfig{Mode: "off", Profile: "auto"},
			},
			want: NativeConfig{Thinking: "off", Reasoning: true, ThinkingFormat: ""},
		},
		{
			name: "output_config_effort suppresses Pi reasoning fields",
			oa: config.OpenAIConfig{
				Model:     "fixture",
				Reasoning: config.OpenAIReasoningConfig{Mode: "on", Effort: "high", Profile: "output_config_effort"},
			},
			want: NativeConfig{Thinking: "off", Reasoning: false, UsesOutputConfig: true},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Resolve(&tc.oa, tc.client); got != tc.want {
				t.Fatalf("Resolve() = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestProviderExtraFields_piNativeNoDuplicateReasoningFields(t *testing.T) {
	oa := &config.OpenAIConfig{
		Reasoning: config.OpenAIReasoningConfig{
			Profile: "openai_compat",
			Mode:    "on",
			Effort:  "high",
			ExtraRequestFields: map[string]interface{}{
				"vendor_option": true,
			},
		},
	}
	got := ProviderExtraFields(oa, nil)
	for _, key := range reasoningPayloadKeysForTest {
		if _, exists := got[key]; exists {
			t.Fatalf("ProviderExtraFields must leave %q to Pi native generation, got %#v", key, got)
		}
	}
	if got["vendor_option"] != true {
		t.Fatalf("vendor option not preserved: %#v", got)
	}
}

func TestProviderExtraFields_outputConfigEffortPreserved(t *testing.T) {
	oa := &config.OpenAIConfig{
		Reasoning: config.OpenAIReasoningConfig{
			Profile: "output_config_effort",
			Mode:    "on",
			ExtraRequestFields: map[string]interface{}{
				"vendor_option": true,
			},
		},
	}
	got := ProviderExtraFields(oa, nil)
	want := map[string]any{"effort": "high"}
	if !reflect.DeepEqual(got["output_config"], want) {
		t.Fatalf("output_config=%#v, want %#v", got["output_config"], want)
	}
	if got["vendor_option"] != true {
		t.Fatalf("vendor option not preserved: %#v", got)
	}

	autoNoEffort := &config.OpenAIConfig{
		Reasoning: config.OpenAIReasoningConfig{
			Profile: "output_config_effort",
			Mode:    "auto",
		},
	}
	if gotAuto := ProviderExtraFields(autoNoEffort, nil); len(gotAuto) != 0 {
		t.Fatalf("auto without effort must omit output_config, got %#v", gotAuto)
	}
}

func TestProviderExtraFields_reasoningOffPreservesUnrelatedFields(t *testing.T) {
	oa := &config.OpenAIConfig{
		Model: "gpt-4o-mini",
		Reasoning: config.OpenAIReasoningConfig{
			Profile: "openai_compat",
			Mode:    "off",
			Effort:  "high",
			ExtraRequestFields: map[string]interface{}{
				"reasoning_effort":     "high",
				"thinking":             map[string]any{"type": "enabled"},
				"enable_thinking":      true,
				"chat_template_kwargs": map[string]any{"enable_thinking": true},
				"vendor_option":        true,
			},
		},
	}
	got := ProviderExtraFields(oa, nil)
	for _, key := range reasoningPayloadKeysForTest {
		if _, ok := got[key]; ok {
			t.Fatalf("agentic fields unexpectedly contain %q: %#v", key, got)
		}
	}
	if got["vendor_option"] != true {
		t.Fatalf("vendor option not preserved: %#v", got)
	}
}

func TestProviderExtraFields_openAICompatDeepseekModelOmitsAllReasoningFields(t *testing.T) {
	oa := &config.OpenAIConfig{
		Provider: "openai_compatible",
		BaseURL:  "http://your-gateway:port/v1",
		Model:    "deepseek-v4-flash-0731",
		Reasoning: config.OpenAIReasoningConfig{
			Mode:    "off",
			Effort:  "high",
			Profile: "openai_compat",
			ExtraRequestFields: map[string]interface{}{
				"thinking":         map[string]any{"type": "disabled"},
				"reasoning_effort": "high",
				"vendor_option":    true,
			},
		},
	}
	got := ProviderExtraFields(oa, nil)
	for _, key := range reasoningPayloadKeysForTest {
		if _, ok := got[key]; ok {
			t.Fatalf("agentic fields unexpectedly contain %q: %#v", key, got)
		}
	}
	if got["vendor_option"] != true {
		t.Fatalf("vendor option not preserved: %#v", got)
	}
}
