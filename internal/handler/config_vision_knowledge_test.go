package handler

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"cyberstrike-ai/internal/agentruntime"
	"cyberstrike-ai/internal/config"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
	"golang.org/x/image/draw"
	"golang.org/x/image/font"
	"golang.org/x/image/font/basicfont"
	"golang.org/x/image/math/fixed"
)

func TestTestEmbeddingAndClearingSavedKnowledgeOverrides(t *testing.T) {
	gin.SetMode(gin.TestMode)

	var seenAuth string
	embedServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/embeddings" {
			http.NotFound(w, r)
			return
		}
		seenAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"index":0,"embedding":[0.1,0.2,0.3,0.4]}]}`))
	}))
	defer embedServer.Close()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	initialYAML := strings.Join([]string{
		"openai:",
		"  provider: openai_compatible",
		"  base_url: " + embedServer.URL + "/v1",
		"  api_key: sk-main-channel",
		"  model: demo-chat",
		"vision:",
		"  enabled: true",
		"  provider: claude",
		"  model: qwen-vl-max",
		"  timeout_seconds: 90",
		"knowledge:",
		"  enabled: false",
		"  base_path: knowledge_base",
		"  embedding:",
		"    provider: openai",
		"    model: text-embedding-v4",
		"    base_url: https://stale.example.test/v1",
		"    api_key: sk-stale",
		"",
	}, "\n")
	if err := os.WriteFile(cfgPath, []byte(initialYAML), 0o600); err != nil {
		t.Fatalf("write config.yaml: %v", err)
	}

	cfg := &config.Config{
		OpenAI: config.OpenAIConfig{
			Provider: "openai_compatible",
			BaseURL:  embedServer.URL + "/v1",
			APIKey:   "sk-main-channel",
			Model:    "demo-chat",
		},
		Vision: config.VisionConfig{
			Enabled:        true,
			Provider:       "claude",
			Model:          "qwen-vl-max",
			TimeoutSeconds: 90,
		},
		Knowledge: config.KnowledgeConfig{
			Enabled:  false,
			BasePath: "knowledge_base",
			Embedding: config.EmbeddingConfig{
				Provider: "openai",
				Model:    "text-embedding-v4",
				BaseURL:  "https://stale.example.test/v1",
				APIKey:   "sk-stale",
			},
		},
	}

	h := &ConfigHandler{
		config:     cfg,
		configPath: cfgPath,
		logger:     zap.NewNop(),
	}

	// 1. TestEmbedding falls back to OpenAI base_url + masked OpenAI api_key when embedding fields are blank.
	rec := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(rec)
	probeBody := `{"embedding":{"provider":"openai","model":"text-embedding-v4","base_url":"","api_key":""},"openai":{"provider":"openai_compatible","base_url":"` + embedServer.URL + `/v1","api_key":"********","model":"demo-chat"}}`
	ctx.Request = httptest.NewRequest(http.MethodPost, "/api/config/test-embedding", strings.NewReader(probeBody))
	ctx.Request.Header.Set("Content-Type", "application/json")
	h.TestEmbedding(ctx)

	if rec.Code != http.StatusOK {
		t.Fatalf("TestEmbedding HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var probeResp struct {
		Success    bool   `json:"success"`
		Dimensions int    `json:"dimensions"`
		Error      string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &probeResp); err != nil {
		t.Fatalf("decode probe response: %v", err)
	}
	if !probeResp.Success || probeResp.Dimensions != 4 {
		t.Fatalf("unexpected probe response: %+v", probeResp)
	}
	if seenAuth != "Bearer sk-main-channel" {
		t.Fatalf("expected fallback Bearer sk-main-channel, got %q", seenAuth)
	}

	// 2. Clearing knowledge.embedding.base_url / api_key and vision.provider / timeout_seconds persists empty values to disk.
	rec = httptest.NewRecorder()
	ctx, _ = gin.CreateTestContext(rec)
	updateBody := `{
		"vision":{"enabled":true,"provider":"","base_url":"","api_key":"","model":"qwen-vl-max","timeout_seconds":0},
		"knowledge":{"enabled":true,"base_path":"knowledge_base","embedding":{"provider":"openai","model":"text-embedding-v4","base_url":"","api_key":""}}
	}`
	ctx.Request = httptest.NewRequest(http.MethodPut, "/api/config", strings.NewReader(updateBody))
	ctx.Request.Header.Set("Content-Type", "application/json")
	h.UpdateConfig(ctx)

	if rec.Code != http.StatusOK {
		t.Fatalf("UpdateConfig HTTP %d: %s", rec.Code, rec.Body.String())
	}
	savedYAML, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read saved config.yaml: %v", err)
	}
	text := string(savedYAML)
	if strings.Contains(text, "stale.example.test") || strings.Contains(text, "sk-stale") {
		t.Fatalf("stale embedding fields were not cleared in config.yaml:\n%s", text)
	}
	if strings.Contains(text, "provider: claude") || strings.Contains(text, "timeout_seconds: 90") {
		t.Fatalf("stale vision fields were not cleared in config.yaml:\n%s", text)
	}
}

func decodeSyntheticProbeDigits(t *testing.T, dataURL string) string {
	t.Helper()
	const prefix = "data:image/png;base64,"
	if !strings.HasPrefix(dataURL, prefix) {
		t.Fatalf("expected base64 PNG data URL, got %q", dataURL)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(dataURL, prefix))
	if err != nil {
		t.Fatalf("decode base64 PNG: %v", err)
	}
	img, err := png.Decode(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("decode PNG: %v", err)
	}
	glyphs := make(map[byte]*image.RGBA, 8)
	for d := byte('2'); d <= '9'; d++ {
		cell := image.NewRGBA(image.Rect(0, 0, 7, 24))
		draw.Draw(cell, cell.Bounds(), image.NewUniform(color.White), image.Point{}, draw.Src)
		drawer := font.Drawer{Dst: cell, Src: image.NewUniform(color.Black), Face: basicfont.Face7x13, Dot: fixed.P(0, 17)}
		drawer.DrawString(string(d))
		glyphs[d] = cell
	}
	var out [6]byte
	for idx := 0; idx < 6; idx++ {
		xBase := 8 + idx*7
		for d := byte('2'); d <= '9'; d++ {
			match := true
			for y := 0; y < 24 && match; y++ {
				for x := 0; x < 7; x++ {
					r1, _, _, _ := img.At((xBase+x)*8, y*8).RGBA()
					r2, _, _, _ := glyphs[d].At(x, y).RGBA()
					if (r1 < 0x8000) != (r2 < 0x8000) {
						match = false
						break
					}
				}
			}
			if match {
				out[idx] = d
				break
			}
		}
		if out[idx] == 0 {
			t.Fatalf("failed to decode digit %d from probe PNG", idx)
		}
	}
	return string(out[:])
}

func TestVisionChannelReuseListModelsProbeAndDeleteGuard(t *testing.T) {
	gin.SetMode(gin.TestMode)

	var seenListAuth, seenListGateway string
	var seenVisionAuth, seenVisionGateway, seenVisionModel string
	replyDigits := true

	minimaxServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/models":
			seenListAuth = r.Header.Get("Authorization")
			seenListGateway = r.Header.Get("X-Gateway-Token")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"MiniMax-VL-01"},{"id":"MiniMax-M4"}]}`))
		case "/v1/chat/completions":
			seenVisionAuth = r.Header.Get("Authorization")
			seenVisionGateway = r.Header.Get("X-Gateway-Token")
			var reqBody struct {
				Model    string `json:"model"`
				Stream   bool   `json:"stream"`
				Messages []struct {
					Content []struct {
						Type     string `json:"type"`
						ImageURL struct {
							URL string `json:"url"`
						} `json:"image_url"`
					} `json:"content"`
				} `json:"messages"`
			}
			if err := json.NewDecoder(r.Body).Decode(&reqBody); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			seenVisionModel = reqBody.Model
			var imageDataURL string
			for _, m := range reqBody.Messages {
				for _, part := range m.Content {
					if part.Type == "image_url" {
						imageDataURL = part.ImageURL.URL
					}
				}
			}
			code := decodeSyntheticProbeDigits(t, imageDataURL)
			answer := code
			if !replyDigits {
				answer = "NO_IMAGE"
			}
			if reqBody.Stream {
				w.Header().Set("Content-Type", "text/event-stream")
				for _, choice := range []map[string]any{
					{"index": 0, "delta": map[string]any{"role": "assistant", "content": answer}, "finish_reason": nil},
					{"index": 0, "delta": map[string]any{}, "finish_reason": "stop"},
				} {
					b, _ := json.Marshal(map[string]any{"id": "fixture", "object": "chat.completion.chunk", "model": reqBody.Model, "choices": []any{choice}})
					_, _ = w.Write([]byte("data: " + string(b) + "\n\n"))
				}
				_, _ = w.Write([]byte("data: [DONE]\n\n"))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"model": reqBody.Model,
				"choices": []map[string]any{
					{"message": map[string]any{"content": answer}},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer minimaxServer.Close()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("ai:\n  default_channel: deepseek\n"), 0o600); err != nil {
		t.Fatalf("write config.yaml: %v", err)
	}

	cfg := &config.Config{
		AI: config.AIConfig{
			DefaultChannel: "deepseek",
			Channels: map[string]config.AIChannelConfig{
				"deepseek": {
					Name:     "DeepSeek",
					Provider: "openai_compatible",
					BaseURL:  "https://deepseek.invalid/v1",
					APIKey:   "sk-deepseek",
					Model:    "deepseek-chat",
				},
				"minimax": {
					Name:     "MiniMax",
					Provider: "openai_compatible",
					BaseURL:  minimaxServer.URL + "/v1",
					APIKey:   "sk-minimax",
					Model:    "MiniMax-VL-01",
					Headers:  map[string]string{"X-Gateway-Token": "mm-gw-secret"},
				},
			},
		},
	}
	cfg.ApplyDefaultAIChannel()
	// Force pure-Go multimodal fallback in TestVision even if a host Pi worker exists outside this test tree.
	cfg.AgentRuntime.WorkerPath = filepath.Join(dir, "no-pi-worker.js")

	h := &ConfigHandler{config: cfg, configPath: cfgPath, logger: zap.NewNop()}

	// 1. ListModels against non-default minimax channel restores minimax's secret and headers.
	rec := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(rec)
	ctx.Request = httptest.NewRequest(http.MethodPost, "/api/config/list-models", strings.NewReader(`{
		"channel_id":"minimax",
		"provider":"openai_compatible",
		"base_url":"`+minimaxServer.URL+`/v1",
		"api_key":"********"
	}`))
	ctx.Request.Header.Set("Content-Type", "application/json")
	h.ListModels(ctx)
	if rec.Code != http.StatusOK {
		t.Fatalf("ListModels HTTP %d: %s", rec.Code, rec.Body.String())
	}
	if seenListAuth != "Bearer sk-minimax" || seenListGateway != "mm-gw-secret" {
		t.Fatalf("unexpected ListModels headers: auth=%q gw=%q", seenListAuth, seenListGateway)
	}

	// 2. TestVision reusing minimax channel with empty vision.model probes MiniMax-VL-01 with a real PNG image.
	rec = httptest.NewRecorder()
	ctx, _ = gin.CreateTestContext(rec)
	ctx.Request = httptest.NewRequest(http.MethodPost, "/api/config/test-vision", strings.NewReader(`{
		"channel_id":"minimax",
		"vision":{"enabled":true,"channel_id":"minimax","model":"","base_url":"","api_key":""}
	}`))
	ctx.Request.Header.Set("Content-Type", "application/json")
	h.TestVision(ctx)
	if rec.Code != http.StatusOK {
		t.Fatalf("TestVision HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var visionResp struct {
		Success bool   `json:"success"`
		Model   string `json:"model"`
		Error   string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &visionResp); err != nil {
		t.Fatalf("decode TestVision response: %v", err)
	}
	if !visionResp.Success || visionResp.Model != "MiniMax-VL-01" {
		t.Fatalf("expected TestVision success on MiniMax-VL-01, got %+v", visionResp)
	}
	if seenVisionAuth != "Bearer sk-minimax" || seenVisionGateway != "mm-gw-secret" || seenVisionModel != "MiniMax-VL-01" {
		t.Fatalf("unexpected TestVision upstream call: auth=%q gw=%q model=%q", seenVisionAuth, seenVisionGateway, seenVisionModel)
	}

	// 3. A text-only model that fails to read the synthetic image fails TestVision instead of passing a text "Hi" ping.
	replyDigits = false
	rec = httptest.NewRecorder()
	ctx, _ = gin.CreateTestContext(rec)
	ctx.Request = httptest.NewRequest(http.MethodPost, "/api/config/test-vision", strings.NewReader(`{
		"vision":{"enabled":true,"channel_id":"minimax"}
	}`))
	ctx.Request.Header.Set("Content-Type", "application/json")
	h.TestVision(ctx)
	if err := json.Unmarshal(rec.Body.Bytes(), &visionResp); err != nil {
		t.Fatalf("decode failed TestVision response: %v", err)
	}
	if visionResp.Success || !strings.Contains(visionResp.Error, "未正确读取测试图片") {
		t.Fatalf("expected text-only model failure on image probe, got %+v", visionResp)
	}

	// 4. Saving vision with channel_id="minimax" and empty vision.model succeeds and persists channel_id;
	// deleting "minimax" while referenced by vision is blocked.
	rec = httptest.NewRecorder()
	ctx, _ = gin.CreateTestContext(rec)
	ctx.Request = httptest.NewRequest(http.MethodPut, "/api/config", strings.NewReader(`{
		"vision":{"enabled":true,"channel_id":"minimax","model":"","provider":"","base_url":"","api_key":""}
	}`))
	ctx.Request.Header.Set("Content-Type", "application/json")
	h.UpdateConfig(ctx)
	if rec.Code != http.StatusOK {
		t.Fatalf("UpdateConfig vision channel reuse HTTP %d: %s", rec.Code, rec.Body.String())
	}
	rawSaved, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read config.yaml: %v", err)
	}
	if !strings.Contains(string(rawSaved), "channel_id: minimax") {
		t.Fatalf("expected channel_id persisted in config.yaml:\n%s", string(rawSaved))
	}

	rec = httptest.NewRecorder()
	ctx, _ = gin.CreateTestContext(rec)
	ctx.Request = httptest.NewRequest(http.MethodPut, "/api/config", strings.NewReader(`{
		"ai_channel":{"channel_id":"minimax","delete":true}
	}`))
	ctx.Request.Header.Set("Content-Type", "application/json")
	h.UpdateConfig(ctx)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "视觉分析") {
		t.Fatalf("expected deleting referenced vision channel to fail with 400, got HTTP %d: %s", rec.Code, rec.Body.String())
	}

	// 5. Unknown vision.channel_id is rejected without mutating live VisionConfig.
	rec = httptest.NewRecorder()
	ctx, _ = gin.CreateTestContext(rec)
	ctx.Request = httptest.NewRequest(http.MethodPut, "/api/config", strings.NewReader(`{
		"vision":{"enabled":true,"channel_id":"ghost-channel","model":""}
	}`))
	ctx.Request.Header.Set("Content-Type", "application/json")
	h.UpdateConfig(ctx)
	if rec.Code != http.StatusBadRequest || h.config.Vision.ChannelID != "minimax" {
		t.Fatalf("expected unknown channel rejected without mutating memory, code=%d channel=%q", rec.Code, h.config.Vision.ChannelID)
	}

	// 6. When Pi worker is available, verify TestVision also succeeds end-to-end through Pi's ProbeImageInput.
	t.Run("pi_worker_probe", func(t *testing.T) {
		if _, err := exec.LookPath("node"); err != nil {
			t.Skip("Node not installed")
		}
		workerPath, err := agentruntime.ResolveWorker("")
		if err != nil {
			t.Skip("build runtime/pi before Pi integration tests")
		}
		h.config.AgentRuntime.WorkerPath = workerPath
		replyDigits = true
		seenVisionGateway = ""

		rec := httptest.NewRecorder()
		ctx, _ := gin.CreateTestContext(rec)
		ctx.Request = httptest.NewRequest(http.MethodPost, "/api/config/test-vision", strings.NewReader(`{
			"vision":{"enabled":true,"channel_id":"minimax","model":""}
		}`))
		ctx.Request.Header.Set("Content-Type", "application/json")
		h.TestVision(ctx)
		if rec.Code != http.StatusOK {
			t.Fatalf("Pi TestVision HTTP %d: %s", rec.Code, rec.Body.String())
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &visionResp); err != nil {
			t.Fatalf("decode Pi TestVision response: %v", err)
		}
		if !visionResp.Success || visionResp.Model != "MiniMax-VL-01" || seenVisionGateway != "mm-gw-secret" {
			t.Fatalf("unexpected Pi TestVision result: resp=%+v gw=%q", visionResp, seenVisionGateway)
		}
	})
}
