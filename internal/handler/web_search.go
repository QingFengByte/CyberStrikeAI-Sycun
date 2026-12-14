package handler

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"cyberstrike-ai/internal/audit"
	"cyberstrike-ai/internal/config"
	"cyberstrike-ai/internal/websearch"
	"github.com/gin-gonic/gin"
	"gopkg.in/yaml.v3"
)

type webSearchRequest struct {
	Enabled        bool     `json:"enabled"`
	Provider       string   `json:"provider"`
	MaxResults     int      `json:"max_results"`
	TimeoutSeconds int      `json:"timeout_seconds"`
	ProxyURL       *string  `json:"proxy_url"`
	BraveAPIKey    *string  `json:"brave_api_key"`
	TavilyAPIKey   *string  `json:"tavily_api_key"`
	DeepSeekAPIKey *string  `json:"deepseek_api_key"`
	KeenableAPIKey *string  `json:"keenable_api_key"`
	ClearKeys      []string `json:"clear_keys"`
	Query          string   `json:"query"`
}

func (r webSearchRequest) merge(old config.WebSearchConfig) (config.WebSearchConfig, error) {
	c := old
	c.Enabled = r.Enabled
	c.Provider = r.Provider
	c.MaxResults = r.MaxResults
	c.TimeoutSeconds = r.TimeoutSeconds
	for _, entry := range []struct {
		input *string
		dest  *string
	}{{r.BraveAPIKey, &c.BraveAPIKey}, {r.TavilyAPIKey, &c.TavilyAPIKey}, {r.DeepSeekAPIKey, &c.DeepSeekAPIKey}, {r.KeenableAPIKey, &c.KeenableAPIKey}} {
		if entry.input != nil && strings.TrimSpace(*entry.input) != "" {
			*entry.dest = strings.TrimSpace(*entry.input)
		}
	}
	if r.ProxyURL != nil && *r.ProxyURL != maskedSecret {
		c.ProxyURL = *r.ProxyURL
	}
	for _, key := range r.ClearKeys {
		switch key {
		case "brave":
			c.BraveAPIKey = ""
		case "tavily":
			c.TavilyAPIKey = ""
		case "deepseek":
			c.DeepSeekAPIKey = ""
		case "keenable":
			c.KeenableAPIKey = ""
		default:
			return c, fmt.Errorf("未知的密钥来源")
		}
	}
	c = websearch.Normalize(c)
	return c, websearch.Validate(c)
}
func webSearchView(c config.WebSearchConfig) gin.H {
	c = websearch.Normalize(c)
	proxy := ""
	if c.ProxyURL != "" {
		proxy = maskedSecret
	}
	return gin.H{"enabled": c.Enabled, "provider": c.Provider, "max_results": c.MaxResults, "timeout_seconds": c.TimeoutSeconds, "proxy_url": proxy,
		"brave_key_set": c.BraveAPIKey != "", "tavily_key_set": c.TavilyAPIKey != "", "deepseek_key_set": c.DeepSeekAPIKey != "", "keenable_key_set": c.KeenableAPIKey != ""}
}
func (h *ConfigHandler) GetWebSearch(c *gin.Context) {
	c.JSON(http.StatusOK, webSearchView(h.webSearch.Config()))
}
func (h *ConfigHandler) UpdateWebSearch(c *gin.Context) {
	var req webSearchRequest
	if c.ShouldBindJSON(&req) != nil {
		c.JSON(400, gin.H{"error": "无效的搜索配置"})
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	next, err := req.merge(h.webSearch.Config())
	if err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	if err = h.saveWebSearch(next); err != nil {
		c.JSON(500, gin.H{"error": "保存搜索配置失败"})
		return
	}
	h.config.WebSearch = next
	h.webSearch.Configure(next)
	h.webSearch.Register(h.mcpServer)
	if h.audit != nil {
		h.audit.Record(c, audit.Entry{Category: "config", Action: "web_search", Result: "success", Message: "联网搜索配置已保存", Detail: map[string]interface{}{"enabled": next.Enabled, "provider": next.Provider}})
	}
	c.JSON(200, webSearchView(next))
}
func (h *ConfigHandler) TestWebSearch(c *gin.Context) {
	var req webSearchRequest
	if c.ShouldBindJSON(&req) != nil {
		c.JSON(400, gin.H{"error": "无效的搜索配置"})
		return
	}
	// Probe the form without persisting it, even while the global switch is off.
	req.Enabled = true
	next, err := req.merge(h.webSearch.Config())
	if err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	query := strings.TrimSpace(req.Query)
	if query == "" {
		query = "CyberStrikeAI"
	}
	start := time.Now()
	result, err := websearch.Search(c.Request.Context(), next, query, next.MaxResults)
	if err != nil {
		c.JSON(200, gin.H{"success": false, "error": err.Error()})
		return
	}
	c.JSON(200, gin.H{"success": true, "latency_ms": time.Since(start).Milliseconds(), "response": result})
}

// Only this YAML section is changed. Failed writes never activate the new config.
func (h *ConfigHandler) saveWebSearch(cfg config.WebSearchConfig) error {
	configFileMu.Lock()
	defer configFileMu.Unlock()
	root, err := loadYAMLDocument(h.configPath)
	if err != nil {
		return err
	}
	node := ensureMap(root.Content[0], "web_search")
	if err = node.Encode(cfg); err != nil {
		return err
	}
	data, err := yaml.Marshal(root)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(h.configPath), ".web-search-*.yaml")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), h.configPath)
}
