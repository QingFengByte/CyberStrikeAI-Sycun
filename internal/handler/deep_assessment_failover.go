package handler

import (
	"fmt"
	"strings"
	"time"

	"cyberstrike-ai/internal/config"
	"cyberstrike-ai/internal/deepassessment"
)

// IsModelRefusalOrQuotaError detects provider safety/content-filter refusals or
// account quota/usage exhaustion that warrant falling over to a configured backup channel.
func IsModelRefusalOrQuotaError(err error) bool {
	if err == nil {
		return false
	}
	text := strings.ToLower(err.Error())
	for _, marker := range []string{
		// Safety / moderation refusal markers
		"content_filter",
		"content_policy",
		"finish_reason: safety",
		`"finish_reason":"safety"`,
		`"finish_reason":"content_filter"`,
		"safety system",
		"output blocked by content moderation",
		"blocked due to safety",
		"model refused",
		"cannot assist with",
		"i cannot fulfill this request",
		"i'm sorry, but i can't assist",
		"抱歉，我无法协助",
		"无法满足该请求",
		// Quota / usage window exhaustion markers (including OpenCode Go / standard gateways)
		"insufficient_quota",
		"quota exceeded",
		"out of budget",
		"billing_hard_limit",
		"monthly usage limit",
		"usage_limit_reached",
		"usage limit reached",
		"gousagelimiterror",
		"credit balance is too low",
	} {
		if strings.Contains(text, marker) {
			return true
		}
	}
	return false
}

// candidateConfigurations builds the ordered [primary, fallback1, fallback2...] configs
// for a task, skipping unavailable or duplicate channels.
func (r *deepAssessmentRuntime) candidateConfigurations(t *deepassessment.Task) ([]struct {
	channel string
	cfg     *config.Config
}, error) {
	primaryCfg, err := r.configuration(t)
	if err != nil {
		return nil, err
	}
	primaryName := strings.TrimSpace(t.Model)
	if primaryName == "" {
		primaryName = primaryCfg.AI.DefaultChannel
	}
	out := []struct {
		channel string
		cfg     *config.Config
	}{{channel: primaryName, cfg: primaryCfg}}

	seen := map[string]bool{strings.ToLower(primaryName): true}
	for _, rawFB := range t.FallbackModels {
		fb := strings.TrimSpace(rawFB)
		if fb == "" || seen[strings.ToLower(fb)] {
			continue
		}
		base, snapErr := r.snapshot()
		if snapErr != nil || base == nil {
			continue
		}
		oa, resolvedID, ok := base.ResolveAIChannel(fb)
		if !ok || seen[strings.ToLower(resolvedID)] {
			continue
		}
		seen[strings.ToLower(fb)] = true
		seen[strings.ToLower(resolvedID)] = true
		baseCopy := *base
		baseCopy.OpenAI = oa
		out = append(out, struct {
			channel string
			cfg     *config.Config
		}{channel: resolvedID, cfg: &baseCopy})
	}
	return out, nil
}

// shouldFailoverAssessmentCandidate decides whether a failed candidate channel
// should fall over to the next configured task fallback model. In addition to
// safety refusals and quota exhaustion, transient channel timeouts/transport
// failures after Pi's internal retries also fall over when a backup exists.
func shouldFailoverAssessmentCandidate(err error) bool {
	return IsModelRefusalOrQuotaError(err) || transientDeepAssessmentModelError(err)
}

func (r *deepAssessmentRuntime) recordFailoverEvent(taskID, stepID, fromCh, toCh string, cause error) {
	if r == nil || r.h == nil || r.h.db == nil {
		return
	}
	reason := "发生请求超时或临时通道异常"
	if IsModelRefusalOrQuotaError(cause) {
		reason = "触发安全拒答或配额限制"
	}
	msg := fmt.Sprintf("主模型渠道 %q %s（%s），自动切换至备用模型渠道 %q 重试。",
		fromCh, reason, deepassessment.Clip(cause.Error(), 240), toCh)
	_, _ = r.h.db.Exec(`INSERT INTO deep_assessment_events(task_id,step_id,kind,message,created_at) VALUES(?,?,?,?,?)`,
		taskID, stepID, "model_failover", msg, time.Now().UTC())
}
