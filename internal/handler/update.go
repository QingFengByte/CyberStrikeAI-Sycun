package handler

import (
	"context"
	"cyberstrike-ai/internal/audit"
	"cyberstrike-ai/internal/config"
	"cyberstrike-ai/internal/update"
	"fmt"
	"net/http"
	"os"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"go.uber.org/zap"
)

// updateRestartDelay is how long a stand-down waits after the response is written: the
// page that asked for the restart gets one more poll window to read the final state
// before the process it is watching goes away. A variable so tests do not sleep for it.
var updateRestartDelay = 2 * time.Second

// defaultBuildRevision can be stamped at link time (-ldflags "-X ...defaultBuildRevision=...")
// for container builds where .git metadata is omitted via .dockerignore.
var defaultBuildRevision string

// UpdateHandler is the "update my own source" surface: what this installation is, what
// its remote has that it does not, and one action that moves the tree and rebuilds the
// binary.
//
// It exists because the alternative was a shell script pointed at one fixed upstream
// repository, which for anyone running a fork meant "downgrade yourself to somebody
// else's code". Here the remote is whatever this directory already tracks, and the person
// at the keyboard never types git or go build.
type UpdateHandler struct {
	root   string // the installation to update: the directory the config file lives in
	logger *zap.Logger
	audit  *audit.Service
	// prepareRestart validates the replacement before the running service shuts down.
	prepareRestart func(activationID string) (func(), error)
	bootID         string
	activationID   string
	buildRevision  string
	// source reports the configured update source (config.yaml update.repo) as the
	// operator last saved it; an empty string means "not configured" and the official
	// repository is used. A function rather than a value because the config can change
	// while the process runs.
	source     func() string
	saveSource func(repo string) error
	// Optional full update config hooks supporting repo + branch.
	updateCfg     func() config.UpdateConfig
	saveUpdateCfg func(cfg config.UpdateConfig) error
	// baseline is the binary this process is actually running: the file on disk at
	// construction time. An update, a rollback or a CLI run that replaces it leaves a
	// different file behind, and that difference is what "restart to activate" means.
	baseline update.BinaryStamp

	mu     sync.Mutex
	jobs   map[string]*updateJob
	order  []string
	active string
}

// updateJob is one running or finished apply. A build takes minutes, so the request
// returns a handle and the page polls it rather than sitting in one HTTP call until the
// compiler finishes.
type updateJob struct {
	ID           string         `json:"id"`
	Kind         string         `json:"kind"`  // apply | adopt | rollback
	State        string         `json:"state"` // running | succeeded | failed
	Started      string         `json:"started"`
	Finished     string         `json:"finished,omitempty"`
	Steps        []update.Step  `json:"steps"`
	Result       *update.Result `json:"result,omitempty"`
	Failure      *update.Error  `json:"failure,omitempty"`
	Restart      bool           `json:"restartRequested"`
	RestartError string         `json:"restartError,omitempty"`
}

// view copies a job for transport, because its fields are written by the job's own
// goroutine: a response must never serialize the live struct. Callers hold h.mu.
func (j *updateJob) view() *updateJob {
	out := *j
	out.Steps = append([]update.Step{}, j.Steps...)
	return &out
}

// NewUpdateHandler takes the audit service as a constructor argument rather than through
// a SetAudit the assembly has to remember: forgetting here is a compile error instead of
// a privileged endpoint that writes no audit records at all.
func NewUpdateHandler(root string, logger *zap.Logger, auditSvc *audit.Service, prepareRestart func(string) (func(), error), activationID string,
	source func() string, saveSource func(repo string) error) *UpdateHandler {
	var revision string
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, setting := range info.Settings {
			if setting.Key == "vcs.revision" {
				revision = setting.Value
				break
			}
		}
	}
	if revision == "" {
		revision = strings.TrimSpace(defaultBuildRevision)
	}
	if revision == "" {
		revision = strings.TrimSpace(os.Getenv("CYBERSTRIKE_BUILD_REVISION"))
	}
	return &UpdateHandler{
		root:           root,
		logger:         logger,
		audit:          auditSvc,
		prepareRestart: prepareRestart,
		bootID:         uuid.NewString(),
		activationID:   activationID,
		buildRevision:  revision,
		source:         source,
		saveSource:     saveSource,
		baseline:       update.StampBinary(root, update.Options{Root: root}),
		jobs:           map[string]*updateJob{},
	}
}

// restartPending reports whether the binary on disk is no longer the one this process is
// running, and when that binary was built (empty when there is nothing on disk to run).
func (h *UpdateHandler) restartPending() (bool, string) {
	stamp := update.StampBinary(h.root, h.options())
	if stamp.Same(h.baseline) {
		return false, ""
	}
	builtAt := ""
	if stamp.Exists {
		builtAt = stamp.ModTime.Format(time.RFC3339)
	}
	return true, builtAt
}

// restartSupervised is a legacy status hint. These environment markers do not
// prove that the supervisor is configured to restart the service.
func restartSupervised() bool {
	return strings.TrimSpace(os.Getenv("XPC_SERVICE_NAME")) != "" ||
		strings.TrimSpace(os.Getenv("INVOCATION_ID")) != "" ||
		strings.TrimSpace(os.Getenv("JOURNAL_STREAM")) != ""
}

// WithUpdateConfig attaches repo+branch persistence callbacks.
func (h *UpdateHandler) WithUpdateConfig(get func() config.UpdateConfig, save func(config.UpdateConfig) error) *UpdateHandler {
	h.updateCfg = get
	h.saveUpdateCfg = save
	return h
}

func (h *UpdateHandler) currentConfig() config.UpdateConfig {
	if h.updateCfg != nil {
		return h.updateCfg()
	}
	if h.source != nil {
		return config.UpdateConfig{Repo: h.source()}
	}
	return config.UpdateConfig{}
}

func (h *UpdateHandler) options() update.Options {
	cfg := h.currentConfig()
	return update.Options{
		Root:    h.root,
		Repo:    cfg.Repo,
		Channel: cfg.EffectiveChannel(),
		Branch:  cfg.Branch,
		Proxy:   cfg.Proxy,
	}
}

// resolveProxyInput maps a submitted proxy value back to the stored proxy when the client
// echoed the masked credential form unchanged.
func (h *UpdateHandler) resolveProxyInput(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	current := strings.TrimSpace(h.currentConfig().Proxy)
	if current != "" && (raw == update.MaskedProxyUserInfo || raw == update.RedactProxyURL(current)) {
		return current
	}
	return raw
}

// sourceView is the configured source as the page edits it: the address (empty = the
// official repository), optional branch (empty = repository default branch), optional
// redacted proxy (empty = process environment), plus the default.
func (h *UpdateHandler) sourceView() gin.H {
	cfg := h.currentConfig()
	repo := strings.TrimSpace(cfg.Repo)
	effectiveChannel := cfg.EffectiveChannel()
	rawChannel := update.NormalizeChannel(cfg.Channel)
	branch := strings.TrimSpace(cfg.Branch)
	proxy := strings.TrimSpace(cfg.Proxy)
	return gin.H{
		"repo":              repo,
		"channel":           effectiveChannel,
		"branch":            branch,
		"proxy":             update.RedactProxyURL(proxy),
		"configured":        repo != "",
		"channelConfigured": rawChannel != "",
		"branchConfigured":  branch != "",
		"proxyConfigured":   proxy != "",
		"defaultRepo":       update.DefaultRepoURL,
		"defaultChannel":    update.ChannelStable,
	}
}

// GetStatus answers GET /api/system/update: the install tree as it is on disk, without a
// network round trip, so opening the page is never gated on GitHub being reachable.
func (h *UpdateHandler) GetStatus(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	snap, err := update.Status(c.Request.Context(), h.options())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	needsRestart, binaryBuiltAt := h.restartPending()
	containerMode := update.ContainerMode()
	canRestart := h.prepareRestart != nil && !containerMode
	c.JSON(http.StatusOK, gin.H{
		"status":             snap,
		"job":                h.latest(),
		"containerMode":      containerMode,
		"canRestart":         canRestart,
		"autoRestart":        canRestart,
		"bootID":             h.bootID,
		"buildRevision":      h.buildRevision,
		"activationTracking": true,
		"supervised":         restartSupervised(),
		"needsRestart":       needsRestart && !containerMode,
		"binaryBuiltAt":      binaryBuiltAt,
		"source":             h.sourceView(),
	})
}

// SetBootHeader runs before auth on the validation route so a client can tell
// a new boot from a revoked or expired session on the current boot.
func (h *UpdateHandler) SetBootHeader(c *gin.Context) {
	c.Header("X-CyberStrike-Boot-ID", h.bootID)
	c.Header("X-CyberStrike-Build-Revision", h.buildRevision)
	activationID := h.activationID
	if activationID == "" {
		activationID = "-"
	}
	c.Header("X-CyberStrike-Activation-ID", activationID)
	c.Header("Cache-Control", "no-store")
}

// Check answers POST /api/system/update/check: fetch the tracked branch and report the
// gap. A failed fetch is a 200 with checkError, not a 500 - "offline" and "bad token"
// are answers the operator needs to read, not server faults to debug.
func (h *UpdateHandler) Check(c *gin.Context) {
	snap, err := update.Check(c.Request.Context(), h.options())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	targetDesc := fmt.Sprintf("分支 %s", snap.TargetBranch)
	if snap.Channel == update.ChannelStable {
		if snap.TargetTag != "" {
			targetDesc = fmt.Sprintf("正式版标签 %s", snap.TargetTag)
		} else {
			targetDesc = "正式版通道"
		}
	}
	h.record(c, "update.check", resultOf(snap.CheckError), fmt.Sprintf("检查更新：%s（%s）", snap.Repo, targetDesc), map[string]interface{}{
		"channel": snap.Channel, "target_tag": snap.TargetTag, "target_branch": snap.TargetBranch,
		"commit": snap.Commit, "remote_commit": snap.RemoteCommit, "behind": snap.Behind, "ahead": snap.Ahead, "error": snap.CheckError,
	})
	c.JSON(http.StatusOK, gin.H{"status": snap})
}

// Branches answers GET /api/system/update/branches: lists remote branches of the
// configured (or previewed via ?repo=...&proxy=...) update source repository via git ls-remote.
func (h *UpdateHandler) Branches(c *gin.Context) {
	opts := h.options()
	if repoParam, hasRepo := c.GetQuery("repo"); hasRepo {
		repoParam = strings.TrimSpace(repoParam)
		if repoParam != "" && !update.ValidRemoteURL(repoParam) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "仓库地址不合法（只允许 https/http/ssh/git/file://、git@host:owner/repo.git 或本机绝对路径）"})
			return
		}
		opts.Repo = repoParam
	}
	if proxyParam, hasProxy := c.GetQuery("proxy"); hasProxy {
		resolved := h.resolveProxyInput(proxyParam)
		if resolved != "" && !update.ValidProxyURL(resolved) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "更新代理地址不合法（只允许 http/https/socks5/socks5h://host:port）"})
			return
		}
		opts.Proxy = resolved
	}
	defaultBranch, branches, err := update.ListBranches(c.Request.Context(), opts)
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	if branches == nil {
		branches = []string{}
	}
	c.JSON(http.StatusOK, gin.H{
		"repo":          opts.Repo,
		"defaultBranch": defaultBranch,
		"branches":      branches,
	})
}

// SaveSource answers POST /api/system/update/source: the operator picks which repository,
// optional target branch, and optional update proxy this installation updates from.
func (h *UpdateHandler) SaveSource(c *gin.Context) {
	var body struct {
		Repo    string  `json:"repo"`
		Channel *string `json:"channel"`
		Branch  string  `json:"branch"`
		Proxy   *string `json:"proxy"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请求体不是合法 JSON"})
		return
	}
	body.Repo = strings.TrimSpace(body.Repo)
	body.Branch = strings.TrimSpace(body.Branch)
	current := h.currentConfig()
	channel := update.NormalizeChannel(current.Channel)
	if body.Channel != nil {
		channel = update.NormalizeChannel(*body.Channel)
	}
	proxy := strings.TrimSpace(current.Proxy)
	if body.Proxy != nil {
		proxy = h.resolveProxyInput(*body.Proxy)
	}
	if body.Repo != "" && !update.ValidRemoteURL(body.Repo) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "仓库地址不合法（只允许 https/http/ssh/git/file://、git@host:owner/repo.git 或本机绝对路径）"})
		return
	}
	if channel != "" && !update.ValidChannel(channel) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "更新通道不合法（只允许 stable 或 beta）"})
		return
	}
	if body.Branch != "" && !update.ValidName(body.Branch) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "目标分支名不合法"})
		return
	}
	if proxy != "" && !update.ValidProxyURL(proxy) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "更新代理地址不合法（只允许 http/https/socks5/socks5h://host:port）"})
		return
	}
	if h.saveUpdateCfg == nil && h.saveSource == nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "本次启动没有接入配置保存，更新源改不了"})
		return
	}
	release, err := update.LockInstall(h.options())
	if err != nil {
		c.JSON(statusForError(err), errorBody(err))
		return
	}
	defer release()
	if busy := h.activeJob(); busy != nil {
		c.JSON(http.StatusConflict, gin.H{"error": "更新进行中，不能切换更新源", "job": busy})
		return
	}
	nextCfg := config.UpdateConfig{
		Repo:    body.Repo,
		Channel: channel,
		Branch:  body.Branch,
		Proxy:   proxy,
	}
	if h.saveUpdateCfg != nil {
		err = h.saveUpdateCfg(nextCfg)
	} else {
		err = h.saveSource(body.Repo)
	}
	if err != nil {
		h.record(c, "update.source", "failure", "保存更新源失败: "+err.Error(), map[string]interface{}{"error": err.Error()})
		c.JSON(http.StatusInternalServerError, gin.H{"error": "保存失败：" + err.Error()})
		return
	}
	redactedProxy := update.RedactProxyURL(proxy)
	effectiveChannel := nextCfg.EffectiveChannel()
	message := "更新源已保存"
	if body.Repo != "" {
		message += "：" + body.Repo
	} else {
		message += "（官方仓库）"
	}
	if effectiveChannel == update.ChannelBeta {
		message += " / Beta 通道"
		if body.Branch != "" {
			message += "（分支 " + body.Branch + "）"
		} else {
			message += "（默认分支）"
		}
	} else {
		message += " / 正式版通道（稳定标签）"
	}
	if redactedProxy != "" {
		message += " / 代理 " + redactedProxy
	}
	h.record(c, "update.source", "success", message, map[string]interface{}{
		"repo":    body.Repo,
		"channel": effectiveChannel,
		"branch":  body.Branch,
		"proxy":   redactedProxy,
	})
	c.JSON(http.StatusOK, gin.H{"source": h.sourceView()})
}

// Adopt answers POST /api/system/update/adopt. Without confirm it is a side-effect-free
// preview (the fetch happens in a throwaway repository outside the install tree); with
// confirm it starts the same kind of job an update does.
func (h *UpdateHandler) Adopt(c *gin.Context) {
	if update.ContainerMode() {
		err := update.ContainerModeError()
		h.record(c, "update.adopt", "failure", err.Message, map[string]interface{}{"reason": err.Reason})
		c.JSON(statusForError(err), errorBody(err))
		return
	}
	var body struct {
		Confirm bool `json:"confirm"`
		Restart bool `json:"restart"`
	}
	if c.Request.ContentLength > 0 {
		if err := c.ShouldBindJSON(&body); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "请求体不是合法 JSON"})
			return
		}
	}
	if body.Confirm && body.Restart && h.prepareRestart == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "本次启动没有提供重启钩子，接入完成后请由外部进程管理器重启服务"})
		return
	}
	if !body.Confirm {
		plan, err := update.Preview(c.Request.Context(), h.options())
		if err != nil {
			h.record(c, "update.adopt", "failure", "接入预览失败: "+err.Error(), map[string]interface{}{"error": errMessage(err)})
			c.JSON(statusForError(err), errorBody(err))
			return
		}
		c.JSON(http.StatusOK, gin.H{"plan": plan})
		return
	}
	job, started := h.startJob("adopt", body.Restart, update.Adopt)
	if !started {
		c.JSON(http.StatusConflict, gin.H{"error": "已有一次更新在进行中", "job": job, "bootID": h.bootID})
		return
	}
	h.record(c, "update.adopt", "started", "开始把目录接入更新源", map[string]interface{}{"job": job.ID, "restart": body.Restart})
	c.JSON(http.StatusAccepted, gin.H{"job_id": job.ID, "state": job.State, "bootID": h.bootID})
}

// Apply answers POST /api/system/update/apply. It starts one job and returns immediately;
// a second concurrent apply is refused, because two processes moving the same working
// tree and swapping the same binary is how an installation becomes unrecoverable.
func (h *UpdateHandler) Apply(c *gin.Context) {
	if update.ContainerMode() {
		err := update.ContainerModeError()
		h.record(c, "update.apply", "failure", err.Message, map[string]interface{}{"reason": err.Reason})
		c.JSON(statusForError(err), errorBody(err))
		return
	}
	var body struct {
		Restart        bool `json:"restart"`
		AllowDowngrade bool `json:"allowDowngrade"`
	}
	if c.Request.ContentLength > 0 {
		if err := c.ShouldBindJSON(&body); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "请求体不是合法 JSON"})
			return
		}
	}
	if body.Restart && h.prepareRestart == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "本次启动没有提供重启钩子，更新完成后请由外部进程管理器重启服务"})
		return
	}

	allowDowngrade := body.AllowDowngrade
	job, started := h.startJob("apply", body.Restart, func(ctx context.Context, opts update.Options, onStep func(update.Step)) (*update.Result, error) {
		opts.AllowDowngrade = allowDowngrade
		return update.Apply(ctx, opts, onStep)
	})
	if !started {
		c.JSON(http.StatusConflict, gin.H{"error": "已有一次更新在进行中", "job": job, "bootID": h.bootID})
		return
	}
	h.record(c, "update.apply", "started", "开始一键更新源码并重编译", map[string]interface{}{
		"job": job.ID, "restart": body.Restart, "allow_downgrade": allowDowngrade,
	})

	c.JSON(http.StatusAccepted, gin.H{"job_id": job.ID, "state": job.State, "bootID": h.bootID})
}

// Restart answers POST /api/system/update/restart: replace this process so the binary
// already on disk - an update or a rollback that ran without one - becomes the thing
// answering requests. It refuses when there is nothing to activate, because a bounce that
// cannot change anything is a dropped service for no reason.
func (h *UpdateHandler) Restart(c *gin.Context) {
	if update.ContainerMode() {
		err := update.ContainerModeError()
		h.record(c, "update.restart", "failure", err.Message, map[string]interface{}{"reason": err.Reason})
		c.JSON(statusForError(err), errorBody(err))
		return
	}
	release, err := update.LockInstall(h.options())
	if err != nil {
		c.JSON(statusForError(err), errorBody(err))
		return
	}
	scheduled := false
	defer func() {
		if !scheduled {
			release()
		}
	}()
	if busy := h.activeJob(); busy != nil {
		c.JSON(http.StatusConflict, gin.H{"error": "更新进行中，等它结束再重启", "job": busy})
		return
	}
	if h.prepareRestart == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "本次启动没有提供重启钩子，请由外部进程管理器重启服务"})
		return
	}
	if needsRestart, _ := h.restartPending(); !needsRestart {
		c.JSON(http.StatusConflict, gin.H{"error": "磁盘上的二进制与当前进程一致，没有待生效的版本", "reason": "nothing_pending"})
		return
	}
	if !update.StampBinary(h.root, h.options()).Exists {
		c.JSON(http.StatusConflict, gin.H{"error": "磁盘上的二进制不存在，无法重启", "reason": "no_binary"})
		return
	}
	activationID := uuid.NewString()
	restart, err := h.prepareRestart(activationID)
	if err != nil {
		failure := &update.Error{Reason: "restart_unavailable", Message: "无法启动磁盘上的二进制：" + err.Error()}
		c.JSON(statusForError(failure), errorBody(failure))
		return
	}
	h.record(c, "update.restart", "started", "重启安装以运行磁盘上的新二进制", nil)
	c.JSON(http.StatusAccepted, gin.H{"restarting": true, "activation_id": activationID, "bootID": h.bootID})
	scheduled = true
	time.AfterFunc(updateRestartDelay, func() { defer release(); restart() })
}

// Job answers GET /api/system/update/job: the running job, or the most recent one, with
// every progress line so far.
func (h *UpdateHandler) Job(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{"job": h.latest()})
}

// Rollback answers POST /api/system/update/rollback: back to the commit the last update
// came from, with the binary kept before the swap. It refuses when HEAD has moved since
// that update, rather than resetting away work nobody asked it to touch.
func (h *UpdateHandler) Rollback(c *gin.Context) {
	if busy := h.activeJob(); busy != nil {
		c.JSON(http.StatusConflict, gin.H{"error": "更新进行中，不能同时回滚", "job": busy})
		return
	}
	res, err := h.rollback(c.Request.Context(), c, h.options(), "")
	if err != nil {
		c.JSON(statusForError(err), errorBody(err))
		return
	}
	c.JSON(http.StatusOK, gin.H{"result": res})
}

// StartRollback queues the specific rollback confirmed in the console. The
// separate route also prevents older servers from treating a confirmed target
// as an unconditional synchronous rollback.
func (h *UpdateHandler) StartRollback(c *gin.Context) {
	if update.ContainerMode() {
		err := update.ContainerModeError()
		h.record(c, "update.rollback", "failure", err.Message, nil)
		c.JSON(statusForError(err), errorBody(err))
		return
	}
	var body struct {
		TargetCommit string `json:"targetCommit" binding:"required,hexadecimal"`
		Restart      bool   `json:"restart"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || (len(body.TargetCommit) != 40 && len(body.TargetCommit) != 64) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请提供已确认的完整回滚提交"})
		return
	}
	if body.Restart && h.prepareRestart == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "当前启动方式不支持自动重启"})
		return
	}
	auditContext := c.Copy()
	job, started := h.startJob("rollback", body.Restart, func(ctx context.Context, opts update.Options, _ func(update.Step)) (*update.Result, error) {
		res, err := h.rollback(ctx, auditContext, opts, body.TargetCommit)
		if err == nil {
			res.NeedsRestart, _ = h.restartPending()
		}
		return res, err
	})
	if !started {
		c.JSON(http.StatusConflict, gin.H{"error": "已有更新或回滚在进行中", "job": job, "bootID": h.bootID})
		return
	}
	c.JSON(http.StatusAccepted, gin.H{"job_id": job.ID, "state": job.State, "bootID": h.bootID})
}

func (h *UpdateHandler) rollback(ctx context.Context, c *gin.Context, opts update.Options, target string) (*update.Result, error) {
	res, err := update.RollbackTo(ctx, opts, target)
	if err != nil {
		h.record(c, "update.rollback", "failure", "回滚失败: "+err.Error(), map[string]interface{}{"error": errMessage(err)})
		return nil, err
	}
	h.record(c, "update.rollback", "success", fmt.Sprintf("已回滚到 %s", res.ToCommit), map[string]interface{}{
		"from": res.FromCommit, "to": res.ToCommit,
	})
	return res, nil
}

func (h *UpdateHandler) startJob(kind string, restart bool, run func(context.Context, update.Options, func(update.Step)) (*update.Result, error)) (*updateJob, bool) {
	h.mu.Lock()
	if h.active != "" {
		current := h.jobs[h.active].view()
		h.mu.Unlock()
		return current, false
	}
	job := &updateJob{
		ID:      fmt.Sprintf("upd-%d", time.Now().UnixNano()),
		Kind:    kind,
		State:   "running",
		Started: time.Now().Format(time.RFC3339),
		Restart: restart,
	}
	h.jobs[job.ID] = job
	h.order = append(h.order, job.ID)
	for len(h.order) > 20 {
		oldest := h.order[0]
		h.order = h.order[1:]
		if oldest != h.active {
			delete(h.jobs, oldest)
		}
	}
	h.active = job.ID
	snapshot := job.view()
	opts := h.options()
	h.mu.Unlock()

	// The update outlives its HTTP request on purpose: the caller gets a handle, and a
	// browser that closes the tab must not cancel a merge halfway through. Once the
	// working tree has moved there is no going back, so the context is generous with
	// time instead of inheriting the request's deadline.
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Minute)
		defer cancel()

		onStep := func(s update.Step) {
			h.mu.Lock()
			job.Steps = append(job.Steps, s)
			h.mu.Unlock()
			if h.logger != nil {
				h.logger.Info("更新进度", zap.String("phase", s.Phase), zap.String("message", s.Message))
			}
		}
		res, err := run(ctx, opts, onStep)
		finish := "succeeded"
		if err != nil {
			finish = "failed"
		}

		h.mu.Lock()
		job.Result = res
		if ue, ok := asUpdateError(err); ok {
			job.Failure = ue
		} else if err != nil {
			job.Failure = &update.Error{Reason: "error", Message: err.Error()}
		}
		job.State = finish
		job.Finished = time.Now().Format(time.RFC3339)
		if job.Restart && finish == "succeeded" && res != nil && res.NeedsRestart && (res.BinaryBuilt || kind == "rollback") && h.prepareRestart != nil {
			release, lockErr := update.LockInstall(opts)
			if lockErr == nil {
				restart, prepareErr := h.prepareRestart(job.ID)
				if prepareErr == nil {
					h.mu.Unlock()
					// Keep both CLI and HTTP writers out until the old executable is replaced.
					time.AfterFunc(updateRestartDelay, func() {
						defer release()
						defer func() { h.mu.Lock(); h.active = ""; h.mu.Unlock() }()
						restart()
					})
					return
				}
				release()
				job.RestartError = prepareErr.Error()
			} else {
				// Another writer acquired the lock after the build.
				job.RestartError = lockErr.Error()
			}
		}
		// A completed job only reports restartRequested if it actually scheduled one.
		job.Restart = false
		h.active = ""
		h.mu.Unlock()
	}()
	return snapshot, true
}

func (h *UpdateHandler) activeJob() *updateJob {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.active == "" {
		return nil
	}
	if job := h.jobs[h.active]; job != nil {
		return job.view()
	}
	return nil
}

func (h *UpdateHandler) latest() *updateJob {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.order) == 0 {
		return nil
	}
	if job := h.jobs[h.order[len(h.order)-1]]; job != nil {
		return job.view()
	}
	return nil
}

func (h *UpdateHandler) record(c *gin.Context, action, result, message string, detail map[string]interface{}) {
	if h.audit == nil {
		return
	}
	h.audit.Record(c, audit.Entry{
		Level:        auditLevelFor(result),
		Category:     "update",
		Action:       action,
		Result:       result,
		Message:      message,
		ResourceType: "system",
		ResourceID:   h.root,
		Detail:       detail,
	})
}

func auditLevelFor(result string) string {
	if result == "failure" {
		return "error"
	}
	return "info"
}

func resultOf(checkError string) string {
	if checkError != "" {
		return "failure"
	}
	return "success"
}

func asUpdateError(err error) (*update.Error, bool) {
	if err == nil {
		return nil, false
	}
	if ue, ok := err.(*update.Error); ok {
		return ue, true
	}
	return nil, false
}

func errMessage(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// statusForError keeps a refusal distinguishable from an accident: the precondition
// failures are the ones the page can act on (409), while anything else is a bad request it
// can show. No case maps a refusal onto a 2xx - a status that reads as accepted would
// contradict the failure the same response carries, and an asynchronous update never asks
// this function (the job's own state says whether it worked).
func statusForError(err error) int {
	ue, ok := asUpdateError(err)
	if !ok {
		return http.StatusInternalServerError
	}
	switch ue.Reason {
	case "local_source_edits", "diverged", "downgrade_confirm_required", "no_stable_tags", "no_state", "moved_since_update", "no_binary", "already_a_repo", "update_busy", "content_path_conflict", "existing_git_metadata", update.ContainerModeReason:
		return http.StatusConflict
	default:
		return http.StatusBadRequest
	}
}

func errorBody(err error) gin.H {
	body := gin.H{"error": errMessage(err)}
	if ue, ok := asUpdateError(err); ok {
		body["reason"] = ue.Reason
		if len(ue.Items) > 0 {
			body["items"] = ue.Items
		}
	}
	return body
}
