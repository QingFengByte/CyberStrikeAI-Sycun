package config

// WebSearchConfig is independent of model credentials and traffic-capture proxies.
// Credentials are only exposed through the dedicated, redacted settings endpoint.
type WebSearchConfig struct {
	Enabled        bool   `yaml:"enabled"`
	Provider       string `yaml:"provider"`
	BraveAPIKey    string `yaml:"brave_api_key,omitempty" json:"-"`
	TavilyAPIKey   string `yaml:"tavily_api_key,omitempty" json:"-"`
	DeepSeekAPIKey string `yaml:"deepseek_api_key,omitempty" json:"-"`
	// KeenableAPIKey is optional: without it the keyless public endpoint is used.
	KeenableAPIKey string `yaml:"keenable_api_key,omitempty" json:"-"`
	ProxyURL       string `yaml:"proxy_url,omitempty" json:"-"`
	MaxResults     int    `yaml:"max_results"`
	TimeoutSeconds int    `yaml:"timeout_seconds"`
}
