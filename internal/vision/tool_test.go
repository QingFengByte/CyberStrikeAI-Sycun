package vision

import (
	"testing"

	"cyberstrike-ai/internal/config"
	"cyberstrike-ai/internal/mcp"
	"cyberstrike-ai/internal/mcp/builtin"

	"go.uber.org/zap"
)

func TestRegisterAnalyzeImageToolReusesChannelAndUnregistersOnDisable(t *testing.T) {
	server := mcp.NewServer(zap.NewNop())
	cfg := &config.Config{
		AI: config.AIConfig{
			DefaultChannel: "deepseek",
			Channels: map[string]config.AIChannelConfig{
				"deepseek": {BaseURL: "https://api.deepseek.com/v1", APIKey: "sk-ds", Model: "deepseek-chat"},
				"minimax":  {BaseURL: "https://api.minimaxi.com/v1", APIKey: "sk-mm", Model: "MiniMax-VL-01"},
			},
		},
		Vision: config.VisionConfig{
			Enabled:   true,
			ChannelID: "minimax",
			Model:     "",
		},
	}

	RegisterAnalyzeImageTool(server, cfg, zap.NewNop())
	hasTool := func() bool {
		for _, tool := range server.GetAllTools() {
			if tool.Name == builtin.ToolAnalyzeImage {
				return true
			}
		}
		return false
	}
	if !hasTool() {
		t.Fatal("expected analyze_image registered when reusing minimax channel model")
	}

	cfg.Vision.Enabled = false
	RegisterAnalyzeImageTool(server, cfg, zap.NewNop())
	if hasTool() {
		t.Fatal("expected analyze_image unregistered when vision is disabled")
	}
}
