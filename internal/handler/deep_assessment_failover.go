package handler

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"cyberstrike-ai/internal/config"
	"cyberstrike-ai/internal/deepassessment"
	"cyberstrike-ai/internal/multiagent"
)

var httpPaymentRequiredStatusPattern = regexp.MustCompile(`(?:^|[^a-z0-9])402(?:$|[^a-z0-9])`)

var modelSafetyRefusalMarkers = []string{
	"content_filter",
	"content_policy",
	"finish_reason: safety",
	`"finish_reason":"safety"`,
	`"finish_reason":"content_filter"`,
	"provider stopped with: sensitive",
	"provider safety refusal",
	"data_inspection_failed",
	"input_moderation",
	"output_moderation",
	"safety system",
	"output blocked by content moderation",
	"blocked due to safety",
	"blocked by safety",
	"against my safety guidelines",
	"violates our usage policy",
	"model refused",
	"cannot assist with",
	"can't assist with",
	"unable to assist with",
	"i cannot fulfill this request",
	"cannot fulfill this request",
	"can't fulfill this request",
	"unable to fulfill this request",
	"i'm sorry, but i can't assist",
	"i'm sorry, but i can't",
	"i am sorry, but i cannot",
	"sorry, i can't help with",
	"sorry, i cannot help with",
	"抱歉，我无法协助",
	"很抱歉，我无法协助",
	"抱歉，我不能协助",
	"无法满足该请求",
	"无法协助执行",
	"无法提供攻击",
	"不能提供渗透",
	"内容安全审核",
	"触发安全风控",
}

var modelQuotaExhaustedMarkers = []string{
	"insufficient_quota",
	"insufficient quota",
	"exceeded_current_quota",
	"quota exceeded",
	"exceeded your current quota",
	"user quota",
	"remain quota",
	"token quota",
	"out of budget",
	"billing_hard_limit",
	"monthly usage limit",
	"usage_limit_reached",
	"usage limit reached",
	"gousagelimiterror",
	"freeusagelimiterror",
	"credit balance is too low",
	"insufficient credits",
	"insufficient_credits",
	"out of credits",
	"insufficient balance",
	"insufficient_balance",
	"balance is insufficient",
	"payment required",
	"arrearage",
	"account is in good standing",
	"accountoverdue",
	`"code":1308`,
	`"code": 1308`,
	`"code":"1308"`,
	"allowance reached",
	"余额不足",
	"余额已用尽",
	"额度不足",
	"额度已用尽",
	"预扣费额度",
	"配额不足",
	"配额已用尽",
	"欠费",
	"套餐已到期",
}

// IsModelRefusalText reports whether a plain-text assistant response (returned
// with HTTP 200 / stopReason=stop instead of an API error) is a model safety refusal.
func IsModelRefusalText(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	text := strings.ToLower(trimmed)
	for _, marker := range modelSafetyRefusalMarkers {
		if strings.Contains(text, marker) {
			return true
		}
	}
	return false
}

// IsModelRefusalOrQuotaError detects provider safety/content-filter refusals or
// account quota/usage exhaustion that warrant falling over to a configured backup channel.
func IsModelRefusalOrQuotaError(err error) bool {
	if err == nil {
		return false
	}
	text := strings.ToLower(err.Error())
	if httpPaymentRequiredStatusPattern.MatchString(text) {
		return true
	}
	for _, marker := range modelSafetyRefusalMarkers {
		if strings.Contains(text, marker) {
			return true
		}
	}
	for _, marker := range modelQuotaExhaustedMarkers {
		if strings.Contains(text, marker) {
			return true
		}
	}
	return false
}

// isChannelAuthOrRoutingError detects per-channel credential or gateway routing
// failures (expired key, 401/403, missing upstream model/channel on OneAPI/NewAPI)
// that cannot succeed by retrying the same channel but can succeed on a backup channel.
func isChannelAuthOrRoutingError(err error) bool {
	if err == nil {
		return false
	}
	text := strings.ToLower(err.Error())
	if nonRetryableAssessmentStatusPattern.MatchString(text) {
		return true
	}
	for _, marker := range []string{
		"unauthorized",
		"forbidden",
		"invalid api key",
		"invalid_api_key",
		"authentication_error",
		"authentication failed",
		"permission_error",
		"account_deactivated",
		"model_not_found",
		"does not exist or you do not have access",
		"no available channel",
		"no_available_channel",
		"bad_response_status_code",
		"无可用渠道",
		"上游负载已饱和",
		"当前分组上游",
		"渠道不可用",
		"令牌已过期",
		"令牌状态不可用",
	} {
		if strings.Contains(text, marker) {
			return true
		}
	}
	return false
}

func assessmentCandidateFailureCause(err error, resultErr, response string, submitted bool) error {
	if err != nil {
		return err
	}
	if submitted {
		return nil
	}
	if strings.TrimSpace(resultErr) != "" {
		return errors.New(strings.TrimSpace(resultErr))
	}
	if IsModelRefusalText(response) {
		return fmt.Errorf("模型返回安全拒答未提交结构化结果: %s", deepassessment.Clip(strings.TrimSpace(response), 200))
	}
	return nil
}

type assessmentCandidateConfig struct {
	channel string
	cfg     *config.Config
}

// candidateConfigurations builds the ordered [primary, ...task.FallbackModels, ...globalModelFailoverChannels]
// configs for a task, skipping unavailable or duplicate physical channels. If t.Model
// itself was removed from config, the first valid fallback channel is promoted cleanly.
func (r *deepAssessmentRuntime) candidateConfigurations(t *deepassessment.Task) ([]assessmentCandidateConfig, error) {
	base, err := r.snapshot()
	if err != nil {
		return nil, err
	}
	if base == nil {
		return nil, fmt.Errorf("配置不可用")
	}
	if t.Role != "" {
		role, ok := base.Roles[t.Role]
		if !ok || !role.Enabled {
			return nil, fmt.Errorf("角色不可用")
		}
	}

	var out []assessmentCandidateConfig
	seenIDs := map[string]bool{}
	var seenPhysical []config.OpenAIConfig

	appendCandidate := func(channelID string, oa config.OpenAIConfig) {
		idKey := strings.ToLower(strings.TrimSpace(channelID))
		if idKey != "" && seenIDs[idKey] {
			return
		}
		for _, prev := range seenPhysical {
			if multiagent.SamePhysicalAIChannel(oa, prev) {
				return
			}
		}
		if idKey != "" {
			seenIDs[idKey] = true
		}
		seenPhysical = append(seenPhysical, oa)
		cp := *base
		cp.OpenAI = oa
		out = append(out, assessmentCandidateConfig{channel: channelID, cfg: &cp})
	}

	primaryReq := strings.TrimSpace(t.Model)
	if primaryReq != "" {
		if oa, resolvedID, ok := base.ResolveAIChannel(primaryReq); ok {
			appendCandidate(resolvedID, oa)
			seenIDs[strings.ToLower(primaryReq)] = true
		}
	} else {
		if oa, resolvedID, ok := base.ResolveAIChannel(""); ok {
			appendCandidate(resolvedID, oa)
		}
	}

	for _, rawFB := range t.FallbackModels {
		fb := strings.TrimSpace(rawFB)
		if fb == "" || seenIDs[strings.ToLower(fb)] {
			continue
		}
		oa, resolvedID, ok := base.ResolveAIChannel(fb)
		if !ok {
			continue
		}
		appendCandidate(resolvedID, oa)
		seenIDs[strings.ToLower(fb)] = true
	}

	globalCap := base.MultiAgent.Runtime.ModelFailoverMaxRetries
	globalAdded := 0
	for _, rawGlobal := range base.MultiAgent.Runtime.ModelFailoverChannels {
		if globalCap > 0 && globalAdded >= globalCap {
			break
		}
		fb := strings.TrimSpace(rawGlobal)
		if fb == "" || seenIDs[strings.ToLower(fb)] {
			continue
		}
		oa, resolvedID, ok := base.ResolveAIChannel(fb)
		if !ok {
			continue
		}
		before := len(out)
		appendCandidate(resolvedID, oa)
		seenIDs[strings.ToLower(fb)] = true
		if len(out) > before {
			globalAdded++
		}
	}

	if len(out) == 0 {
		return nil, fmt.Errorf("模型渠道不可用")
	}
	if len(out) > 1 {
		for i := range out {
			out[i].cfg.MultiAgent.Runtime.ModelFailoverChannels = nil
		}
	}
	return out, nil
}

// shouldFailoverAssessmentCandidate decides whether a failed candidate channel
// should fall over to the next configured fallback model. Covers safety refusals,
// quota/balance exhaustion, channel credential/routing errors, and transient
// channel timeouts/transport failures after Pi's internal retries.
func shouldFailoverAssessmentCandidate(err error) bool {
	return IsModelRefusalOrQuotaError(err) || isChannelAuthOrRoutingError(err) || transientDeepAssessmentModelError(err)
}

func (r *deepAssessmentRuntime) recordFailoverEvent(taskID, stepID, fromCh, toCh string, cause error) {
	if r == nil || r.h == nil || r.h.db == nil {
		return
	}
	reason := "发生请求超时或临时通道异常"
	if IsModelRefusalOrQuotaError(cause) {
		reason = "触发安全拒答或配额限制"
	} else if isChannelAuthOrRoutingError(cause) {
		reason = "通道鉴权失败或上游无可用渠道"
	}
	msg := fmt.Sprintf("主模型渠道 %q %s（%s），自动切换至备用模型渠道 %q 重试。",
		fromCh, reason, deepassessment.Clip(cause.Error(), 240), toCh)
	_, _ = r.h.db.Exec(`INSERT INTO deep_assessment_events(task_id,step_id,kind,message,created_at) VALUES(?,?,?,?,?)`,
		taskID, stepID, "model_failover", msg, time.Now().UTC())
}
