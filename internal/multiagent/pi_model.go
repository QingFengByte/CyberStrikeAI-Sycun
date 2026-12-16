package multiagent

import (
	"cyberstrike-ai/internal/agentruntime"
	"cyberstrike-ai/internal/config"
	"cyberstrike-ai/internal/reasoning"
	"maps"
	"strings"
)

func piModelConfig(oa config.OpenAIConfig, intent *reasoning.ClientIntent, conversationID string) agentruntime.Model {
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
	endpoint := oa
	endpoint.BaseURL = base

	rc := reasoning.Resolve(&endpoint, intent)
	thinking := rc.Thinking
	reasoningEnabled := rc.Reasoning
	var thinkingLevelMap map[string]any
	if api != "openai-completions" {
		thinking = reasoning.ThinkingLevel(&endpoint, intent)
		reasoningEnabled = thinking != "off"
	} else if rc.OffEffort != "" {
		thinkingLevelMap = map[string]any{"off": rc.OffEffort}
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
	extra := reasoning.ProviderExtraFields(&endpoint, intent)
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
		if !endpoint.UsesOfficialOpenAIReasoning() {
			compat["supportsDeveloperRole"] = false
		}
		if !nativeVendor && oa.IsLocalContextProfile() {
			compat["maxTokensField"] = "max_tokens"
			compat["supportsStore"] = false
		}
		if rc.UsesOutputConfig {
			compat["supportsReasoningEffort"] = false
		} else if rc.ThinkingFormat != "" {
			compat["thinkingFormat"] = rc.ThinkingFormat
			switch rc.ThinkingFormat {
			case "deepseek":
				compat["requiresReasoningContentOnAssistantMessages"] = true
				compat["maxTokensField"] = "max_tokens"
			case "openai", "qwen":
				compat["supportsReasoningEffort"] = true
			case "zai":
				compat["maxTokensField"] = "max_tokens"
			}
		}
	}
	return agentruntime.Model{
		Provider:         provider,
		API:              api,
		ID:               oa.Model,
		BaseURL:          base,
		APIKey:           oa.APIKey,
		Headers:          headers,
		ContextWindow:    window,
		InputBudget:      budget,
		MaxTokens:        oa.MaxCompletionTokensEffective(),
		ImageInput:       oa.ImageInputCapability(),
		Reasoning:        &reasoningEnabled,
		Thinking:         thinking,
		ThinkingLevelMap: thinkingLevelMap,
		ExtraFields:      extra,
		Compat:           compat,
		CompactToolJSON:  oa.IsEconomyContextProfile(),
	}
}

// SamePhysicalAIChannel reports whether two resolved channels target the exact
// same upstream endpoint, model, API key, and headers. Channels sharing a model
// and gateway URL with different API keys (multi-account backup keys) are distinct.
func SamePhysicalAIChannel(a, b config.OpenAIConfig) bool {
	provA := strings.ToLower(strings.TrimSpace(a.Provider))
	if provA == "" || provA == "openai_compatible" {
		provA = "openai"
	}
	provB := strings.ToLower(strings.TrimSpace(b.Provider))
	if provB == "" || provB == "openai_compatible" {
		provB = "openai"
	}
	if provA != provB {
		return false
	}
	if strings.TrimRight(strings.TrimSpace(a.BaseURL), "/") != strings.TrimRight(strings.TrimSpace(b.BaseURL), "/") {
		return false
	}
	if strings.TrimSpace(a.Model) != strings.TrimSpace(b.Model) {
		return false
	}
	if strings.TrimSpace(a.APIKey) != strings.TrimSpace(b.APIKey) {
		return false
	}
	return maps.Equal(a.Headers, b.Headers)
}

type ResolvedFailoverChannel struct {
	ID      string
	Name    string
	OpenAI  config.OpenAIConfig
}

// ResolveFailoverChannels resolves configured model_failover_channels against cfg.AI,
// skipping missing entries and deduplicating identical physical channels while preserving
// distinct API-key backup accounts and honoring model_failover_max_retries.
func ResolveFailoverChannels(cfg *config.Config, primary config.OpenAIConfig) []ResolvedFailoverChannel {
	if cfg == nil || len(cfg.MultiAgent.Runtime.ModelFailoverChannels) == 0 {
		return nil
	}
	capLimit := cfg.MultiAgent.Runtime.ModelFailoverMaxRetries
	seenPhysical := []config.OpenAIConfig{primary}
	seenIDs := make(map[string]struct{}, len(cfg.MultiAgent.Runtime.ModelFailoverChannels))
	out := make([]ResolvedFailoverChannel, 0, len(cfg.MultiAgent.Runtime.ModelFailoverChannels))
	for _, rawID := range cfg.MultiAgent.Runtime.ModelFailoverChannels {
		id := strings.TrimSpace(rawID)
		if id == "" {
			continue
		}
		ch, resolvedID, ok := cfg.ResolveAIChannel(id)
		if !ok {
			continue
		}
		idKey := strings.ToLower(resolvedID)
		if _, dup := seenIDs[idKey]; dup {
			continue
		}
		duplicatePhysical := false
		for _, existing := range seenPhysical {
			if SamePhysicalAIChannel(ch, existing) {
				duplicatePhysical = true
				break
			}
		}
		if duplicatePhysical {
			continue
		}
		seenIDs[idKey] = struct{}{}
		seenPhysical = append(seenPhysical, ch)
		displayName := resolvedID
		if rawCh, exists := cfg.AI.Channels[resolvedID]; exists && strings.TrimSpace(rawCh.Name) != "" {
			displayName = strings.TrimSpace(rawCh.Name)
		}
		out = append(out, ResolvedFailoverChannel{
			ID:     resolvedID,
			Name:   displayName,
			OpenAI: ch,
		})
		if capLimit > 0 && len(out) >= capLimit {
			break
		}
	}
	return out
}

// ResolveFailoverOpenAIChannels returns the ordered backup OpenAIConfig slice for single-shot callers.
func ResolveFailoverOpenAIChannels(cfg *config.Config, primary config.OpenAIConfig) []config.OpenAIConfig {
	resolved := ResolveFailoverChannels(cfg, primary)
	if len(resolved) == 0 {
		return nil
	}
	out := make([]config.OpenAIConfig, 0, len(resolved))
	for _, item := range resolved {
		out = append(out, item.OpenAI)
	}
	return out
}

func annotatePiModelChannel(cfg *config.Config, oa config.OpenAIConfig, m *agentruntime.Model) {
	if cfg == nil || m == nil || len(cfg.AI.Channels) == 0 {
		return
	}
	if defID := strings.TrimSpace(cfg.AI.DefaultChannel); defID != "" {
		if defCh, resolvedID, ok := cfg.AI.ResolveChannel(defID); ok && SamePhysicalAIChannel(defCh, oa) {
			m.ChannelID = resolvedID
			if raw, exists := cfg.AI.Channels[resolvedID]; exists && strings.TrimSpace(raw.Name) != "" {
				m.ChannelName = strings.TrimSpace(raw.Name)
			}
			return
		}
	}
	for id, raw := range cfg.AI.Channels {
		if SamePhysicalAIChannel(raw.ToOpenAIConfig(), oa) {
			m.ChannelID = id
			if strings.TrimSpace(raw.Name) != "" {
				m.ChannelName = strings.TrimSpace(raw.Name)
			}
			return
		}
	}
}

func buildPiFailoverModels(cfg *config.Config, primary config.OpenAIConfig, intent *reasoning.ClientIntent, conversationID string) []agentruntime.Model {
	resolved := ResolveFailoverChannels(cfg, primary)
	if len(resolved) == 0 {
		return nil
	}
	out := make([]agentruntime.Model, 0, len(resolved))
	for _, item := range resolved {
		m := piModelConfig(item.OpenAI, intent, conversationID)
		m.ChannelID = item.ID
		m.ChannelName = item.Name
		out = append(out, m)
	}
	return out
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
