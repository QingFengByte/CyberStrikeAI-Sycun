package handler

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"cyberstrike-ai/internal/config"
	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
	"gopkg.in/yaml.v3"
)

func TestUpdateMultiAgentConfigWritesAgentModelResilience(t *testing.T) {
	doc := &yaml.Node{
		Kind: yaml.DocumentNode,
		Content: []*yaml.Node{{
			Kind: yaml.MappingNode,
			Tag:  "!!map",
		}},
	}

	updateMultiAgentConfig(doc, config.MultiAgentConfig{
		Enabled:                      true,
		RobotDefaultAgentMode:        "deep",
		PlanExecuteLoopMaxIterations: 3,
		Runtime: config.AgentTuningConfig{
			ModelRetryMaxRetries:    5,
			ModelRetryMaxBackoffSec: 45,
			ModelFailoverChannels:   []string{"backup-openai", "backup-claude", "backup-openai"},
			ModelFailoverMaxRetries: 2,
		},
	})

	var got struct {
		MultiAgent struct {
			Runtime struct {
				ModelRetryMaxRetries    int      `yaml:"model_retry_max_retries"`
				ModelRetryMaxBackoffSec int      `yaml:"model_retry_max_backoff_sec"`
				ModelFailoverChannels   []string `yaml:"model_failover_channels"`
				ModelFailoverMaxRetries int      `yaml:"model_failover_max_retries"`
			} `yaml:"runtime"`
		} `yaml:"multi_agent"`
	}
	if err := doc.Decode(&got); err != nil {
		t.Fatalf("decode config yaml: %v", err)
	}

	mw := got.MultiAgent.Runtime
	if mw.ModelRetryMaxRetries != 5 {
		t.Fatalf("model_retry_max_retries = %d, want 5", mw.ModelRetryMaxRetries)
	}
	if mw.ModelRetryMaxBackoffSec != 45 {
		t.Fatalf("model_retry_max_backoff_sec = %d, want 45", mw.ModelRetryMaxBackoffSec)
	}
	if mw.ModelFailoverMaxRetries != 2 {
		t.Fatalf("model_failover_max_retries = %d, want 2", mw.ModelFailoverMaxRetries)
	}
	wantChannels := []string{"backup-openai", "backup-claude"}
	if len(mw.ModelFailoverChannels) != len(wantChannels) {
		t.Fatalf("model_failover_channels = %#v, want %#v", mw.ModelFailoverChannels, wantChannels)
	}
	for i, want := range wantChannels {
		if mw.ModelFailoverChannels[i] != want {
			t.Fatalf("model_failover_channels[%d] = %q, want %q", i, mw.ModelFailoverChannels[i], want)
		}
	}
}

func TestUpdateConfigSupportsNestedMultiAgentRuntimeFailoverAndDefaultChannelSwitch(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	initialYAML := `ai:
  default_channel: primary
  channels:
    primary:
      name: Primary
      provider: openai_compatible
      base_url: https://primary.example/v1
      api_key: sk-primary
      model: model-primary
    backup:
      name: Backup
      provider: claude
      base_url: https://backup.example
      api_key: sk-backup
      model: claude-backup
multi_agent:
  enabled: true
  batch_use_multi_agent: true
  robot_default_agent_mode: deep
`
	if err := os.WriteFile(cfgPath, []byte(initialYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	h := &ConfigHandler{config: cfg, configPath: cfgPath, logger: zap.NewNop()}
	r := gin.New()
	r.GET("/config", h.GetConfig)
	r.PUT("/config", h.UpdateConfig)

	// 1. Nested multi_agent.runtime.model_failover_channels (as written in config.yaml) must persist
	// without resetting multi_agent.enabled / batch_use_multi_agent / robot_default_agent_mode.
	nestedPayload := `{"multi_agent":{"runtime":{"model_failover_channels":["backup"],"model_failover_max_retries":1}}}`
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "/config", bytes.NewBufferString(nestedPayload))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("PUT nested runtime failover failed: %d %s", w.Code, w.Body.String())
	}
	if !cfg.MultiAgent.Enabled || !cfg.MultiAgent.BatchUseMultiAgent || cfg.MultiAgent.RobotDefaultAgentMode != "deep" {
		t.Fatalf("partial multi_agent update clobbered existing flags: %+v", cfg.MultiAgent)
	}
	if len(cfg.MultiAgent.Runtime.ModelFailoverChannels) != 1 || cfg.MultiAgent.Runtime.ModelFailoverChannels[0] != "backup" || cfg.MultiAgent.Runtime.ModelFailoverMaxRetries != 1 {
		t.Fatalf("nested runtime failover not saved: %+v", cfg.MultiAgent.Runtime)
	}

	// 2. Full GET /config round-trip switching ai.default_channel to backup while openai block still carries old primary fields
	// must NOT overwrite ai.channels["backup"] with the old primary model.
	getW := httptest.NewRecorder()
	r.ServeHTTP(getW, httptest.NewRequest(http.MethodGet, "/config", nil))
	if getW.Code != http.StatusOK {
		t.Fatalf("GET /config failed: %d", getW.Code)
	}
	var doc map[string]any
	if err := json.Unmarshal(getW.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	aiMap := doc["ai"].(map[string]any)
	aiMap["default_channel"] = "backup"
	body, _ := json.Marshal(map[string]any{
		"ai":     aiMap,
		"openai": doc["openai"],
	})
	putW := httptest.NewRecorder()
	putReq := httptest.NewRequest(http.MethodPut, "/config", bytes.NewReader(body))
	putReq.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(putW, putReq)
	if putW.Code != http.StatusOK {
		t.Fatalf("PUT default_channel switch failed: %d %s", putW.Code, putW.Body.String())
	}
	if cfg.AI.DefaultChannel != "backup" || cfg.OpenAI.Model != "claude-backup" || cfg.AI.Channels["backup"].Model != "claude-backup" {
		t.Fatalf("default_channel switch corrupted backup channel: default=%q runtime=%+v backup=%+v", cfg.AI.DefaultChannel, cfg.OpenAI, cfg.AI.Channels["backup"])
	}
}
