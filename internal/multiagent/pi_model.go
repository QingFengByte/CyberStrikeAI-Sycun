package multiagent

import (
	"cyberstrike-ai/internal/agentruntime"
	"cyberstrike-ai/internal/config"
	"cyberstrike-ai/internal/reasoning"
	"strings"
)

func piModelConfig(oa config.OpenAIConfig, intent *reasoning.ClientIntent, conversationID string) agentruntime.Model {
	thinking := reasoning.ThinkingLevel(&oa, intent)
	api := "openai-completions"
	provider := strings.ToLower(strings.TrimSpace(oa.Provider))
	nativeVendor := true
	switch provider {
	case "claude", "anthropic":
		api, nativeVendor = "anthropic-messages", false
	case "gemini", "google":
		api = "google-generative-ai"
	case "vertex", "google-vertex":
		api = "google-vertex"
	case "bedrock":
		api = "bedrock-converse-stream"
	case "mistral":
		api = "mistral-conversations"
	case "azure-responses":
		api = "azure-openai-responses"
	default:
		nativeVendor = false
		if oa.OpenAIToolsRequireResponses() {
			api = "openai-responses"
		}
	}
	base := strings.TrimRight(strings.TrimSpace(oa.BaseURL), "/")
	if base == "" {
		if provider == "openrouter" {
			base = "https://openrouter.ai/api/v1"
		} else {
			base = piDefaultBaseURL(api)
		}
	}
	headers := map[string]string{}
	for key, value := range oa.Headers {
		if strings.Contains(value, "%session_id%") && conversationID == "" {
			continue
		}
		headers[key] = strings.ReplaceAll(value, "%session_id%", conversationID)
	}
	budget := oa.EffectiveMaxTotalTokens()
	window := oa.EffectiveContextWindow()
	if window <= 0 {
		window = budget + oa.MaxCompletionTokensEffective()
	}
	extra := reasoning.ProviderExtraFields(&oa, intent)
	if api == "openai-responses" || nativeVendor {
		extra = oa.Reasoning.ExtraRequestFields
	}
	compat := map[string]any{}
	// Omission is opt-in: removing an explicit store:false globally could
	// change retention behavior on otherwise working compatible gateways.
	// ProviderExtraFields returns a copy, so this cannot mutate channel config.
	if value, exists := extra["store"]; api == "openai-completions" && exists && value == nil {
		compat["supportsStore"] = false
		delete(extra, "store")
	}
	if api == "openai-completions" {
		// Pi's custom provider defaults unknown endpoints to developer messages
		// when thinking is enabled. Compatible APIs may only accept system.
		endpoint := oa
		endpoint.BaseURL = base
		if !endpoint.UsesOfficialOpenAIReasoning() {
			compat["supportsDeveloperRole"] = false
		}
	}
	if !nativeVendor && oa.IsLocalContextProfile() {
		compat["maxTokensField"] = "max_tokens"
		compat["supportsStore"] = false
	}
	profile := oa.Reasoning.ProfileEffective()
	if api == "openai-completions" && (profile == "deepseek" || profile == "deepseek_compat" || (profile == "auto" && oa.IsDeepSeekEndpointOrModel())) {
		compat["thinkingFormat"] = "deepseek"
		compat["requiresReasoningContentOnAssistantMessages"] = true
		compat["maxTokensField"] = "max_tokens"
	}
	return agentruntime.Model{Provider: provider, API: api, ID: oa.Model, BaseURL: base, APIKey: oa.APIKey, Headers: headers, ContextWindow: window, InputBudget: budget, MaxTokens: oa.MaxCompletionTokensEffective(), ImageInput: oa.ImageInputCapability(), Thinking: thinking, ExtraFields: extra, Compat: compat, CompactToolJSON: oa.IsEconomyContextProfile()}
}

// piDefaultBaseURL mirrors the SDK's own provider endpoints. Azure is per-resource,
// so it has no universal default and must be configured explicitly.
func piDefaultBaseURL(api string) string {
	switch api {
	case "anthropic-messages":
		return "https://api.anthropic.com"
	case "google-generative-ai":
		return "https://generativelanguage.googleapis.com/v1beta"
	case "google-vertex":
		return "https://aiplatform.googleapis.com/v1"
	case "bedrock-converse-stream":
		return "https://bedrock-runtime.us-east-1.amazonaws.com"
	case "mistral-conversations":
		return "https://api.mistral.ai"
	case "azure-openai-responses":
		return ""
	default:
		return "https://api.openai.com/v1"
	}
}
