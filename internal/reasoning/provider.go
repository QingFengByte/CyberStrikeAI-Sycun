// Package reasoning resolves provider-neutral reasoning intent and Pi-native model configuration.
package reasoning

import (
	"strings"

	"cyberstrike-ai/internal/config"
)

// ClientIntent is optional per-request override from ChatRequest.reasoning.
type ClientIntent struct {
	Mode   string
	Effort string
}

// NativeConfig describes the Pi-native reasoning configuration resolved for a channel and request.
type NativeConfig struct {
	// Thinking is the SDK thinkingLevel ("off", "minimal", "low", "medium", "high", "xhigh", "max").
	Thinking string
	// Reasoning controls Pi's Model.reasoning capability flag.
	// True when thinking is active (Thinking != "off"), or when Mode == "off" requires
	// Pi to emit an explicit disable parameter on OpenAI-completions compatible protocols.
	Reasoning bool
	// OffEffort sets Model.thinkingLevelMap["off"] when an explicit string effort
	// (such as "none" on supported official OpenAI models) disables reasoning.
	OffEffort string
	// ThinkingFormat selects Pi's OpenAICompletionsCompat.thinkingFormat when non-empty.
	// Empty leaves format auto-detection to Pi (or indicates a non-completions protocol / output_config).
	ThinkingFormat string
	// UsesOutputConfig reports whether reasoning is expressed via ExtraFields["output_config"]
	// rather than Pi's built-in thinkingFormat/reasoning_effort fields.
	UsesOutputConfig bool
}

// ThinkingLevel is the SDK-level selection, independent of provider wire fields.
func ThinkingLevel(oa *config.OpenAIConfig, client *ClientIntent) string {
	if oa == nil {
		return "off"
	}
	mode := effectiveModeForModel(oa, client)
	if mode == "off" {
		return "off"
	}
	effort := effectiveEffort(&oa.Reasoning, client, oa.Reasoning.AllowClientReasoningEffective())
	if effort != "" {
		return effort
	}
	if mode == "on" {
		return "medium"
	}
	return "off"
}

// Resolve computes the Pi-native reasoning parameters for an OpenAI-completions or compatible channel.
// Under mode=auto without an explicit effort, both Thinking="off" and Reasoning=false so Pi omits all
// reasoning fields and leaves behavior to the server default.
func Resolve(oa *config.OpenAIConfig, client *ClientIntent) NativeConfig {
	if oa == nil {
		return NativeConfig{Thinking: "off"}
	}
	sr := &oa.Reasoning
	mode := effectiveModeForModel(oa, client)
	wp := resolveWireProfile(oa, sr)
	if wp == wireOutputConfig {
		return NativeConfig{Thinking: "off", Reasoning: false, UsesOutputConfig: true}
	}
	format := resolveThinkingFormat(oa, sr)
	thinking := ThinkingLevel(oa, client)
	if thinking != "off" {
		return NativeConfig{
			Thinking:       thinking,
			Reasoning:      true,
			ThinkingFormat: format,
		}
	}
	if mode != "off" || wp == wireClaude {
		return NativeConfig{
			Thinking:       "off",
			Reasoning:      false,
			ThinkingFormat: format,
		}
	}
	if oa.SupportsOpenAIReasoningNone() {
		return NativeConfig{
			Thinking:       "off",
			Reasoning:      true,
			OffEffort:      "none",
			ThinkingFormat: format,
		}
	}
	if formatHasExplicitDisable(format, oa.BaseURL) {
		return NativeConfig{
			Thinking:       "off",
			Reasoning:      true,
			ThinkingFormat: format,
		}
	}
	return NativeConfig{
		Thinking:       "off",
		Reasoning:      false,
		ThinkingFormat: format,
	}
}

type wireProfile int

const (
	wireNone wireProfile = iota
	wireClaude
	wirePiNative
	wireOutputConfig
)

// ProviderExtraFields preserves admin extra_request_fields (and output_config_effort, which has no
// Pi thinkingFormat equivalent). Standard reasoning fields (thinking, reasoning_effort, enable_thinking,
// reasoning, chat_template_kwargs) are generated natively by Pi.
func ProviderExtraFields(oa *config.OpenAIConfig, client *ClientIntent) map[string]any {
	if oa == nil {
		return nil
	}
	sr := &oa.Reasoning
	allowClient := sr.AllowClientReasoningEffective()
	mode := effectiveModeForModel(oa, client)
	fields := cloneExtraRequestFields(sr.ExtraRequestFields)
	if mode == "off" {
		clearReasoningExtraFields(fields)
		return fields
	}
	if resolveWireProfile(oa, sr) == wireOutputConfig {
		e := effectiveEffort(sr, client, allowClient)
		if mode == "on" && e == "" {
			e = "high"
		}
		if e != "" {
			if fields == nil {
				fields = make(map[string]any)
			}
			fields["output_config"] = map[string]any{"effort": effortStringForAPI(e)}
		}
	}
	return fields
}

func cloneExtraRequestFields(fields map[string]interface{}) map[string]any {
	if len(fields) == 0 {
		return nil
	}
	out := make(map[string]any, len(fields))
	for k, v := range fields {
		out[k] = v
	}
	return out
}

func clearReasoningExtraFields(fields map[string]any) {
	for _, key := range []string{
		"thinking",
		"reasoning_effort",
		"output_config",
		"reasoning",
		"enable_thinking",
		"chat_template_kwargs",
		"chat_template_args",
	} {
		delete(fields, key)
	}
}

func effectiveMode(sr *config.OpenAIReasoningConfig, client *ClientIntent, allowClient bool) string {
	server := strings.ToLower(strings.TrimSpace(sr.ModeEffective()))
	if server == "" || server == "default" {
		server = "auto"
	}
	if !allowClient || client == nil {
		return server
	}
	cm := strings.ToLower(strings.TrimSpace(client.Mode))
	if cm == "" || cm == "default" {
		return server
	}
	return cm
}

func effectiveEffort(sr *config.OpenAIReasoningConfig, client *ClientIntent, allowClient bool) string {
	se := normalizeEffort(sr.Effort)
	if !allowClient || client == nil {
		return se
	}
	ce := normalizeEffort(client.Effort)
	if ce != "" {
		return ce
	}
	return se
}

func normalizeEffort(s string) string {
	e := strings.ToLower(strings.TrimSpace(s))
	switch e {
	case "minimal", "low", "medium", "high", "max", "xhigh":
		return e
	default:
		return ""
	}
}

func resolveWireProfile(oa *config.OpenAIConfig, sr *config.OpenAIReasoningConfig) wireProfile {
	provider := strings.TrimSpace(oa.Provider)
	if strings.EqualFold(provider, "claude") || strings.EqualFold(provider, "anthropic") {
		return wireClaude
	}
	switch strings.ToLower(strings.TrimSpace(sr.ProfileEffective())) {
	case "output_config", "output_config_effort":
		return wireOutputConfig
	default:
		return wirePiNative
	}
}

func resolveThinkingFormat(oa *config.OpenAIConfig, sr *config.OpenAIReasoningConfig) string {
	switch strings.ToLower(strings.TrimSpace(sr.ProfileEffective())) {
	case "output_config", "output_config_effort":
		return ""
	case "deepseek", "deepseek_compat", "ant_ling", "ant-ling":
		return "deepseek"
	case "openai", "openai_compat":
		if oa.IsOpenRouterEndpoint() {
			return "openrouter"
		}
		return "openai"
	case "qwen", "qwen_compat":
		return "qwen"
	case "qwen_chat_template", "qwen-chat-template":
		return "qwen-chat-template"
	case "chat_template", "chat-template":
		return "chat-template"
	case "zai", "zai_compat":
		return "zai"
	case "openrouter", "openrouter_compat":
		return "openrouter"
	case "together", "together_compat":
		return "together"
	case "string_thinking", "string-thinking":
		return "string-thinking"
	case "baseten", "baseten_compat":
		return "baseten"
	case "auto", "":
		if oa.IsOpenRouterEndpoint() {
			return "openrouter"
		}
		if oa.IsDeepSeekEndpointOrModel() {
			return "deepseek"
		}
		return ""
	default:
		return ""
	}
}

func formatHasExplicitDisable(format, baseURL string) bool {
	switch format {
	case "deepseek", "qwen", "qwen-chat-template", "zai", "openrouter", "together", "string-thinking":
		return true
	case "openai", "chat-template", "baseten":
		return false
	}
	u := strings.ToLower(strings.TrimSpace(baseURL))
	return strings.Contains(u, "deepseek") ||
		strings.Contains(u, "api.ant-ling.com") ||
		strings.Contains(u, "api.z.ai") ||
		strings.Contains(u, "open.bigmodel.cn") ||
		strings.Contains(u, "openrouter.ai") ||
		strings.Contains(u, "api.together.ai") ||
		strings.Contains(u, "api.together.xyz")
}

func effortStringForAPI(e string) string {
	// 原样透传：OpenAI 官方多为 xhigh，部分兼容网关为 max，由配置/对话 effort 选择。
	return strings.ToLower(strings.TrimSpace(e))
}
