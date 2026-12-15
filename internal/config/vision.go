package config

import "strings"

// VisionConfig 独立视觉模型与 analyze_image 工具参数；enabled 且有效模型非空时注册 MCP 工具 analyze_image。
type VisionConfig struct {
	Enabled                  bool   `yaml:"enabled" json:"enabled"`
	ChannelID                string `yaml:"channel_id,omitempty" json:"channel_id,omitempty"`
	APIKey                   string `yaml:"api_key,omitempty" json:"api_key,omitempty"`
	BaseURL                  string `yaml:"base_url,omitempty" json:"base_url,omitempty"`
	Model                    string `yaml:"model,omitempty" json:"model,omitempty"`
	Provider                 string `yaml:"provider,omitempty" json:"provider,omitempty"`
	TimeoutSeconds           int    `yaml:"timeout_seconds,omitempty" json:"timeout_seconds,omitempty"`
	MaxImageBytes            int64  `yaml:"max_image_bytes,omitempty" json:"max_image_bytes,omitempty"`
	MaxDimension             int    `yaml:"max_dimension,omitempty" json:"max_dimension,omitempty"`
	JPEGQuality              int    `yaml:"jpeg_quality,omitempty" json:"jpeg_quality,omitempty"`
	MaxPayloadBytes          int64  `yaml:"max_payload_bytes,omitempty" json:"max_payload_bytes,omitempty"`
	SkipPreprocessBelowBytes int64  `yaml:"skip_preprocess_below_bytes,omitempty" json:"skip_preprocess_below_bytes,omitempty"` // 0=始终压缩；默认 2MB 且长边已<=max_dimension 时原图直传
	Detail                   string `yaml:"detail,omitempty" json:"detail,omitempty"`                                           // low | high | auto
}

func (v VisionConfig) TimeoutSecondsEffective() int {
	if v.TimeoutSeconds <= 0 {
		return 60
	}
	return v.TimeoutSeconds
}

func (v VisionConfig) MaxImageBytesEffective() int64 {
	if v.MaxImageBytes <= 0 {
		return 5 * 1024 * 1024
	}
	return v.MaxImageBytes
}

func (v VisionConfig) MaxDimensionEffective() int {
	if v.MaxDimension <= 0 {
		return 2048
	}
	return v.MaxDimension
}

func (v VisionConfig) JPEGQualityEffective() int {
	if v.JPEGQuality <= 0 || v.JPEGQuality > 100 {
		return 82
	}
	return v.JPEGQuality
}

func (v VisionConfig) MaxPayloadBytesEffective() int64 {
	if v.MaxPayloadBytes <= 0 {
		return 512 * 1024
	}
	return v.MaxPayloadBytes
}

// SkipPreprocessBelowBytesEffective 低于该字节数且长边<=max_dimension、且<=max_payload 时可原图直传；0 表示始终压缩。
func (v VisionConfig) SkipPreprocessBelowBytesEffective() int64 {
	if v.SkipPreprocessBelowBytes < 0 {
		return 0
	}
	return v.SkipPreprocessBelowBytes
}

func (v VisionConfig) DetailEffective() string {
	d := strings.ToLower(strings.TrimSpace(v.Detail))
	switch d {
	case "high", "low", "auto":
		return d
	default:
		return "low"
	}
}

// OpenAICfgEffective 合并所选通道（或默认 openai）配置与 vision 覆盖项，供 VL ChatModel 使用。
// vision.api_key / base_url / provider / model 留空或省略时，沿用 base 对应字段；
// 显式覆盖 provider / base_url / api_key 时视为独立接口身份，不继承原通道自定义 Headers 与上下文预算。
func (v VisionConfig) OpenAICfgEffective(base OpenAIConfig) OpenAIConfig {
	out := base
	customIdentity := strings.TrimSpace(v.Provider) != "" || strings.TrimSpace(v.BaseURL) != "" || strings.TrimSpace(v.APIKey) != ""
	if customIdentity {
		out.Headers = nil
		out.ContextWindow = 0
		out.MaxTotalTokens = 0
		out.MaxCompletionTokens = 0
		out.ContextProfile = ""
	} else {
		out.Headers = ExpandHeaderMap(base.Headers)
	}
	if k := strings.TrimSpace(v.APIKey); k != "" {
		out.APIKey = k
	}
	if u := strings.TrimSpace(v.BaseURL); u != "" {
		out.BaseURL = u
	}
	if m := strings.TrimSpace(v.Model); m != "" {
		if m != strings.TrimSpace(base.Model) {
			out.ContextWindow = 0
		}
		out.Model = m
	}
	if p := strings.TrimSpace(v.Provider); p != "" {
		out.Provider = p
	}
	out.ImageInput = "enabled"
	out.Reasoning = OpenAIReasoningConfig{Mode: "off"}
	return out
}

// Ready 表示独立 VisionConfig 自身已启用且显式填写了模型名（不含通道继承；跨通道判定使用 Config.VisionReady）。
func (v VisionConfig) Ready() bool {
	return v.Enabled && strings.TrimSpace(v.Model) != ""
}

// VisionBaseOpenAI 解析视觉分析所复用的基础模型通道配置。
// 显式指定 vision.channel_id 时必须命中 ai.channels 中对应通道，不静默回退到其他通道；
// vision.channel_id 留空时跟随默认 AI 通道（或旧版主 openai 配置）。
func (c *Config) VisionBaseOpenAI() (OpenAIConfig, string, bool) {
	if c == nil {
		return OpenAIConfig{}, "", false
	}
	if raw := strings.TrimSpace(c.Vision.ChannelID); raw != "" {
		oa, id, ok := c.AI.ResolveChannel(raw)
		return oa, id, ok
	}
	oa, id, _ := c.ResolveAIChannel("")
	return oa, id, true
}

// VisionOpenAIConfig 返回合并通道与覆盖项后的生效视觉模型配置。
func (c *Config) VisionOpenAIConfig() (OpenAIConfig, bool) {
	base, _, ok := c.VisionBaseOpenAI()
	if !ok {
		return OpenAIConfig{}, false
	}
	return c.Vision.OpenAICfgEffective(base), true
}

// VisionReady 表示视觉分析已启用且能解析出有效的模型名称（来自 vision.model 或复用的通道）。
func (c *Config) VisionReady() bool {
	if c == nil || !c.Vision.Enabled {
		return false
	}
	oa, ok := c.VisionOpenAIConfig()
	return ok && strings.TrimSpace(oa.Model) != ""
}
