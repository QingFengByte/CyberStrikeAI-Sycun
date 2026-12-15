package handler

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cyberstrike-ai/internal/config"
	"cyberstrike-ai/internal/update"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

// writeFakeBinary puts an executable-shaped file where update.StampBinary looks, so the
// "the process is running an older build than the disk" state can be produced for real.
func writeFakeBinary(t *testing.T, root, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(root, update.Binary), []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
}

// The HTTP contract of "update my own source in one click": status without a network
// round trip, an apply that returns a job handle instead of blocking a request open for
// the length of a compile, and refusals that stay distinguishable from accidents.

func newUpdateRouter(root string, restart func()) (*gin.Engine, *UpdateHandler) {
	return newUpdateRouterWithSource(root, restart, nil, nil)
}

func newUpdateRouterWithSource(root string, restart func(),
	source func() string, save func(string) error) (*gin.Engine, *UpdateHandler) {
	gin.SetMode(gin.TestMode)
	var prepare func(string) (func(), error)
	if restart != nil {
		prepare = func(string) (func(), error) { return restart, nil }
	}
	h := NewUpdateHandler(root, nil, nil, prepare, "", source, save)
	router := gin.New()
	router.GET("/api/system/update", h.GetStatus)
	router.GET("/api/system/update/job", h.Job)
	router.POST("/api/system/update/check", h.Check)
	router.POST("/api/system/update/apply", h.Apply)
	router.POST("/api/system/update/restart", h.Restart)
	router.POST("/api/system/update/rollback", h.Rollback)
	router.POST("/api/system/update/rollback/job", h.StartRollback)
	router.POST("/api/system/update/adopt", h.Adopt)
	router.POST("/api/system/update/source", h.SaveSource)
	return router, h
}

func doUpdate(router *gin.Engine, method, path, body string) *httptest.ResponseRecorder {
	var reader *strings.Reader
	if body == "" {
		reader = strings.NewReader("")
	} else {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, reader)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
}

func TestUpdateStatusIsServedWithoutTouchingTheNetwork(t *testing.T) {
	router, _ := newUpdateRouter(t.TempDir(), nil)

	w := doUpdate(router, http.MethodGet, "/api/system/update", "")
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", w.Code, w.Body)
	}
	var body struct {
		Status struct {
			Root       string `json:"root"`
			Installed  bool   `json:"installed"`
			CheckError string `json:"checkError"`
			CanBuild   bool   `json:"canBuild"`
		} `json:"status"`
		Job        *struct{ ID string } `json:"job"`
		CanRestart bool                 `json:"canRestart"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Status.Root == "" || body.Status.Installed {
		t.Errorf("a plain directory must report its root and that it is not a git tree: %+v", body.Status)
	}
	if body.Status.CheckError == "" {
		t.Error("the reason an update cannot run must be readable on the page, not just a status code")
	}
	if body.Job != nil {
		t.Error("job must be null before anything has been applied")
	}
	if body.CanRestart {
		t.Error("canRestart must be false when no restart hook was wired")
	}
}

func TestUpdateApplyReturnsAJobAndReportsAnHonestFailure(t *testing.T) {
	router, _ := newUpdateRouter(t.TempDir(), nil)

	w := doUpdate(router, http.MethodPost, "/api/system/update/apply", `{"restart":false}`)
	if w.Code != http.StatusAccepted {
		t.Fatalf("apply should be accepted and return a handle, got %d %s", w.Code, w.Body)
	}
	var started struct {
		JobID string `json:"job_id"`
		State string `json:"state"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &started); err != nil {
		t.Fatal(err)
	}
	if started.JobID == "" {
		t.Fatal("apply must return the job id the page polls")
	}

	// The job runs against a non-git directory, so it finishes with a refusal rather
	// than a merge. What matters is that the reported failure is the real reason.
	deadline := time.Now().Add(10 * time.Second)
	var finished struct {
		Job struct {
			State   string `json:"state"`
			Failure struct {
				Reason string `json:"reason"`
			} `json:"failure"`
		} `json:"job"`
	}
	for time.Now().Before(deadline) {
		w = doUpdate(router, http.MethodGet, "/api/system/update/job", "")
		if err := json.Unmarshal(w.Body.Bytes(), &finished); err != nil {
			t.Fatal(err)
		}
		if finished.Job.State != "running" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if finished.Job.State != "failed" {
		t.Fatalf("job state = %q, want failed for a non-git install", finished.Job.State)
	}
	if finished.Job.Failure.Reason != "not_a_repo" {
		t.Errorf("failure reason = %q, want not_a_repo", finished.Job.Failure.Reason)
	}
}

func TestUpdateApplyRefusesRestartWhenNothingCanStartTheProcessAgain(t *testing.T) {
	router, _ := newUpdateRouter(t.TempDir(), nil)

	w := doUpdate(router, http.MethodPost, "/api/system/update/apply", `{"restart":true}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400: restarting without a supervisor would just stop the platform", w.Code)
	}
	if !strings.Contains(w.Body.String(), "重启") {
		t.Errorf("the refusal must say why: %s", w.Body)
	}
}

func TestUpdateApplyRejectsMalformedBody(t *testing.T) {
	router, _ := newUpdateRouter(t.TempDir(), nil)

	w := doUpdate(router, http.MethodPost, "/api/system/update/apply", `{"restart": "yes please"}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d body = %s, want 400 for a body that is not valid JSON", w.Code, w.Body)
	}
	// A rejected request must not have left a job behind: the page would then poll a
	// phantom update.
	if job := doUpdate(router, http.MethodGet, "/api/system/update/job", ""); !strings.Contains(job.Body.String(), `"job":null`) {
		t.Errorf("a 400 apply must not create a job, got %s", job.Body)
	}
}

func TestUpdateRollbackWithoutARecordedUpdateIsAConflict(t *testing.T) {
	root := t.TempDir()
	router, _ := newUpdateRouter(root, nil)

	w := doUpdate(router, http.MethodPost, "/api/system/update/rollback", "")
	if w.Code != http.StatusConflict {
		t.Fatalf("status = %d body = %s, want 409", w.Code, w.Body)
	}
	var body map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["reason"] != "no_state" {
		t.Errorf("reason = %v, want no_state so the page can say there is nothing to undo", body["reason"])
	}
}

func TestUpdateConfirmedRollbackRestoresPreviousInstall(t *testing.T) {
	upstream, install := t.TempDir(), t.TempDir()
	run := func(dir, name string, args ...string) string {
		t.Helper()
		cmd := exec.Command(name, args...)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s %v: %v\n%s", name, args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	write := func(root, rel, value string) {
		t.Helper()
		path := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(value), 0644); err != nil {
			t.Fatal(err)
		}
	}
	run(upstream, "git", "init", "-q", "-b", "main")
	run(upstream, "git", "config", "user.name", "Test")
	run(upstream, "git", "config", "user.email", "test@example.com")
	write(upstream, "go.mod", "module fixture\n\ngo 1.22\n")
	commit := func(version string) {
		write(upstream, "cmd/server/main.go", "package main\nfunc main() { println(\""+version+"\") }\n")
		run(upstream, "git", "add", ".")
		run(upstream, "git", "commit", "-qm", version)
	}
	commit("first")
	run(install, "git", "clone", "-q", upstream, ".")
	previous := run(install, "git", "rev-parse", "HEAD")
	bin := filepath.Join(install, update.Binary)
	run(install, "go", "build", "-o", bin, "./cmd/server")
	binaryHash := func() [sha256.Size]byte {
		t.Helper()
		data, err := os.ReadFile(bin)
		if err != nil {
			t.Fatal(err)
		}
		return sha256.Sum256(data)
	}
	before := binaryHash()
	commit("second")
	commit("third")
	opts := update.Options{Root: install, Repo: upstream}
	if _, err := update.Apply(context.Background(), opts, nil); err != nil {
		t.Fatal(err)
	}
	after := binaryHash()
	if after == before {
		t.Fatal("update did not replace the binary")
	}
	write(install, "data/session.txt", "written after the update")
	write(install, "config.yaml", "custom: true\n")
	restarted := make(chan struct{}, 1)
	router, h := newUpdateRouter(install, func() { restarted <- struct{}{} })
	submit := func(target string) *updateJob {
		t.Helper()
		w := doUpdate(router, http.MethodPost, "/api/system/update/rollback/job", `{"targetCommit":"`+target+`","restart":true}`)
		if w.Code != http.StatusAccepted {
			t.Fatalf("rollback: %d %s", w.Code, w.Body)
		}
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
			if job := h.latest(); job.Kind == "rollback" && job.State != "running" {
				return job
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("rollback job did not finish")
		return nil
	}
	stale := submit(run(install, "git", "rev-parse", "HEAD~1"))
	if stale.Failure == nil || stale.Failure.Reason != "rollback_target_changed" || binaryHash() != after {
		t.Fatalf("stale confirmation: %+v", stale)
	}
	job := submit(previous)
	if job.State != "succeeded" || !job.Restart || binaryHash() != before || run(install, "git", "rev-parse", "HEAD") != previous {
		t.Fatalf("confirmed rollback: %+v", job)
	}
	select {
	case <-restarted:
	case <-time.After(10 * time.Second):
		t.Fatal("restored binary was not scheduled for activation")
	}
	for rel, want := range map[string]string{"data/session.txt": "written after the update", "config.yaml": "custom: true\n"} {
		if got, err := os.ReadFile(filepath.Join(install, rel)); err != nil || string(got) != want {
			t.Fatalf("rollback changed %s: %q, %v", rel, got, err)
		}
	}
}

func TestUpdateConcurrentRollbackFollowsActiveJob(t *testing.T) {
	router, h := newUpdateRouter(t.TempDir(), nil)
	job := &updateJob{ID: "existing", Kind: "apply", State: "running"}
	h.active = job.ID
	h.jobs[job.ID] = job
	h.order = []string{job.ID}
	response := doUpdate(router, http.MethodPost, "/api/system/update/rollback/job", `{"targetCommit":"`+strings.Repeat("a", 40)+`"}`)
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), job.ID) {
		t.Fatalf("concurrent rollback: %d %s", response.Code, response.Body)
	}
	if !h.mu.TryLock() {
		t.Fatal("concurrent request left the job mutex locked")
	}
	h.mu.Unlock()
}

func TestUpdateSourceSaveValidatesBeforeWriting(t *testing.T) {
	var saved []string
	router, _ := newUpdateRouterWithSource(t.TempDir(), nil,
		func() string { return "" },
		func(repo string) error { saved = append(saved, repo); return nil })

	// git's ext:: transport runs commands; it must never reach the config.
	w := doUpdate(router, http.MethodPost, "/api/system/update/source", `{"repo":"ext::sh -c true"}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d body = %s, want 400 for an ext:: address", w.Code, w.Body)
	}
	if len(saved) != 0 {
		t.Fatalf("a refused save must not reach the config layer: %v", saved)
	}

	// A valid save is trimmed and lands in the config layer as one address.
	w = doUpdate(router, http.MethodPost, "/api/system/update/source", `{"repo":" https://github.com/Sycun/CyberStrikeAI.git "}`)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s, want 200", w.Code, w.Body)
	}
	if len(saved) != 1 || saved[0] != "https://github.com/Sycun/CyberStrikeAI.git" {
		t.Fatalf("saved = %v, want the trimmed address", saved)
	}

	// An empty address is the way back to the official repository, not an error.
	w = doUpdate(router, http.MethodPost, "/api/system/update/source", `{"repo":""}`)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s, want 200 for the reset-to-default save", w.Code, w.Body)
	}
	if len(saved) != 2 || saved[1] != "" {
		t.Fatalf("saved = %v, want the reset to reach the config layer", saved)
	}
}

func TestUpdateStatusCarriesTheConfiguredSource(t *testing.T) {
	router, _ := newUpdateRouterWithSource(t.TempDir(), nil,
		func() string { return "https://github.com/Sycun/CyberStrikeAI.git" }, nil)

	w := doUpdate(router, http.MethodGet, "/api/system/update", "")
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	var body struct {
		Source struct {
			Repo        string `json:"repo"`
			Configured  bool   `json:"configured"`
			DefaultRepo string `json:"defaultRepo"`
		} `json:"source"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if !body.Source.Configured || body.Source.Repo != "https://github.com/Sycun/CyberStrikeAI.git" {
		t.Fatalf("source = %+v, want the configured address", body.Source)
	}
	if body.Source.DefaultRepo != update.DefaultRepoURL {
		t.Fatalf("defaultRepo = %q, want the official repository the page offers as the default", body.Source.DefaultRepo)
	}
}

func TestUpdateAdoptRefusesAnAddressGitMustNeverSee(t *testing.T) {
	// A plain directory with an unusable source: the refusal must come back before any
	// fetch, so this test never touches the network.
	router, _ := newUpdateRouterWithSource(t.TempDir(), nil,
		func() string { return "ext::sh -c true" }, nil)

	w := doUpdate(router, http.MethodPost, "/api/system/update/adopt", `{}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d body = %s, want 400", w.Code, w.Body)
	}
	var body map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["reason"] != "bad_source" {
		t.Fatalf("reason = %v, want bad_source so the page can say what is wrong", body["reason"])
	}
}

// The "restart to activate" contract: the page must be able to tell that the binary on
// disk is no longer the one answering requests, the supervision hint must come from the
// environment rather than a guess, and the stand-down must never run when it cannot
// change anything.

func TestUpdateStatusReportsAPendingBinaryAndSupervision(t *testing.T) {
	root := t.TempDir()
	writeFakeBinary(t, root, "the build this process is running")
	router, _ := newUpdateRouter(root, func() {})

	type statusBody struct {
		NeedsRestart  bool   `json:"needsRestart"`
		BinaryBuiltAt string `json:"binaryBuiltAt"`
		Supervised    bool   `json:"supervised"`
		Status        struct {
			HasBinary bool `json:"hasBinary"`
		} `json:"status"`
	}
	read := func() statusBody {
		w := doUpdate(router, http.MethodGet, "/api/system/update", "")
		if w.Code != http.StatusOK {
			t.Fatalf("status = %d body = %s", w.Code, w.Body)
		}
		var body statusBody
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		return body
	}

	if got := read(); got.NeedsRestart || got.BinaryBuiltAt != "" {
		t.Fatalf("a freshly started process must call the binary it is running current: %+v", got)
	}
	if !read().Status.HasBinary {
		t.Fatal("the fake binary has to be visible as hasBinary for this test to mean anything")
	}

	// A swap (update, rollback or a CLI run) replaces the file; the process is now old and
	// the page has to be able to say so.
	writeFakeBinary(t, root, "a different build that is now on disk")
	after := read()
	if !after.NeedsRestart || after.BinaryBuiltAt == "" {
		t.Fatalf("replacing the binary must be reported as pending, with when it was built: %+v", after)
	}

	// Retain the supervision hint for older clients; it does not control autoRestart.
	t.Setenv("XPC_SERVICE_NAME", "")
	t.Setenv("INVOCATION_ID", "")
	t.Setenv("JOURNAL_STREAM", "")
	if read().Supervised {
		t.Error("with no supervisor markers in the environment, supervised must be false")
	}
	t.Setenv("XPC_SERVICE_NAME", "com.example.thing")
	if !read().Supervised {
		t.Error("XPC_SERVICE_NAME is launchd's own marker")
	}
}

func TestUpdateRestartOnlyStandsDownWhenSomethingIsPending(t *testing.T) {
	root := t.TempDir()
	writeFakeBinary(t, root, "v1")
	fired := make(chan struct{}, 1)
	router, _ := newUpdateRouter(root, func() { fired <- struct{}{} })

	old := updateRestartDelay
	updateRestartDelay = 20 * time.Millisecond
	t.Cleanup(func() { updateRestartDelay = old })

	// Nothing on disk to activate: a bounce would drop the service and change nothing.
	w := doUpdate(router, http.MethodPost, "/api/system/update/restart", "")
	if w.Code != http.StatusConflict {
		t.Fatalf("status = %d body = %s, want 409 when no binary is pending", w.Code, w.Body)
	}
	if !strings.Contains(w.Body.String(), "nothing_pending") {
		t.Errorf("the refusal must carry its reason: %s", w.Body)
	}
	select {
	case <-fired:
		t.Fatal("a refused restart must not stand the process down")
	case <-time.After(80 * time.Millisecond):
	}

	// A new binary is on disk now; the restart is exactly what makes it real.
	writeFakeBinary(t, root, "v2")
	w = doUpdate(router, http.MethodPost, "/api/system/update/restart", "")
	if w.Code != http.StatusAccepted {
		t.Fatalf("status = %d body = %s, want 202", w.Code, w.Body)
	}
	select {
	case <-fired:
	case <-time.After(2 * time.Second):
		t.Fatal("the stand-down hook was never called")
	}
}

func TestUpdateRestartRefusesWithoutAHookOrDuringAJob(t *testing.T) {
	root := t.TempDir()
	writeFakeBinary(t, root, "v1")

	// No hook: standing down would just stop the platform.
	router, _ := newUpdateRouter(root, nil)
	writeFakeBinary(t, root, "v2")
	w := doUpdate(router, http.MethodPost, "/api/system/update/restart", "")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d body = %s, want 400 without a restart hook", w.Code, w.Body)
	}

	// A running job owns the tree; standing down halfway through a merge is how an
	// installation becomes unrecoverable.
	router2, h := newUpdateRouter(root, func() {})
	h.mu.Lock()
	h.active = "busy"
	h.jobs["busy"] = &updateJob{ID: "busy", Kind: "apply", State: "running"}
	h.mu.Unlock()
	w = doUpdate(router2, http.MethodPost, "/api/system/update/restart", "")
	if w.Code != http.StatusConflict {
		t.Fatalf("status = %d body = %s, want 409 while a job is running", w.Code, w.Body)
	}
	if !strings.Contains(w.Body.String(), "busy") {
		t.Errorf("the conflict must hand back the job that owns the tree: %s", w.Body)
	}
}

func TestUpdateSourceSaveAndRestartRespectInstallLock(t *testing.T) {
	root := t.TempDir()
	saved := false
	router, _ := newUpdateRouterWithSource(root, func() {}, nil, func(string) error { saved = true; return nil })
	release, err := update.LockInstall(update.Options{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	for _, endpoint := range []string{"source", "restart"} {
		w := doUpdate(router, http.MethodPost, "/api/system/update/"+endpoint, `{"repo":""}`)
		if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "update_busy") {
			t.Fatalf("%s did not respect CLI lock: %d %s", endpoint, w.Code, w.Body)
		}
	}
	if saved {
		t.Fatal("source changed while another operation owned the installation")
	}
}

func TestUpdateRestartRefusesMissingExecutable(t *testing.T) {
	root := t.TempDir()
	writeFakeBinary(t, root, "old")
	router, _ := newUpdateRouter(root, func() { t.Error("missing binary must not cause shutdown") })
	if err := os.Remove(filepath.Join(root, update.Binary)); err != nil {
		t.Fatal(err)
	}
	w := doUpdate(router, http.MethodPost, "/api/system/update/restart", "")
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "no_binary") {
		t.Fatalf("restart accepted a missing executable: %d %s", w.Code, w.Body)
	}
}

func TestFailedUpdateSourceWriteKeepsActiveSource(t *testing.T) {
	const original = "https://github.com/AIPentest/CyberStrikeAI.git"
	h := &ConfigHandler{configPath: filepath.Join(t.TempDir(), "missing.yaml"), config: &config.Config{Update: config.UpdateConfig{Repo: original}}}
	if err := h.SetUpdateSource("https://example.com/another.git"); err == nil {
		t.Fatal("missing config must refuse the write")
	}
	if got := h.UpdateSource(); got != original {
		t.Fatalf("failed save changed live update source to %q", got)
	}
}

func TestUpdateContainerModeRefusesInPlaceMutations(t *testing.T) {
	t.Setenv("CYBERSTRIKE_CONTAINER", "docker")
	t.Setenv("CYBERSTRIKE_BUILD_REVISION", "abc123456789")
	root := t.TempDir()
	writeFakeBinary(t, root, "v1")
	router, _ := newUpdateRouter(root, func() { t.Error("container mode must never schedule self-restart") })

	w := doUpdate(router, http.MethodGet, "/api/system/update", "")
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/system/update status = %d body = %s", w.Code, w.Body)
	}
	body := w.Body.String()
	if !strings.Contains(body, `"containerMode":true`) || !strings.Contains(body, `"canRestart":false`) {
		t.Fatalf("expected containerMode=true and canRestart=false, got: %s", body)
	}

	for _, endpoint := range []string{"apply", "adopt", "restart", "rollback"} {
		w := doUpdate(router, http.MethodPost, "/api/system/update/"+endpoint, `{}`)
		if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), update.ContainerModeReason) {
			t.Fatalf("POST /api/system/update/%s status = %d body = %s, want 409 container_mode", endpoint, w.Code, w.Body)
		}
	}
}

func TestUpdateSourcePersistsAndRedactsProxyAndAcceptsSCPSSH(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("version: \"v1.8.5\"\nserver:\n  port: 8080\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfgHandler := &ConfigHandler{
		configPath: cfgPath,
		config:     &config.Config{},
		logger:     zap.NewNop(),
	}
	router, h := newUpdateRouter(dir, nil)
	h.WithUpdateConfig(cfgHandler.GetUpdateConfig, cfgHandler.SetUpdateConfig)
	router.GET("/api/system/update/branches", h.Branches)

	// Reject malformed proxy URLs and unsupported channel values.
	bad := doUpdate(router, http.MethodPost, "/api/system/update/source", `{"repo":"","branch":"","proxy":"file:///etc/passwd"}`)
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid proxy, got %d %s", bad.Code, bad.Body)
	}
	badChannel := doUpdate(router, http.MethodPost, "/api/system/update/source", `{"repo":"","channel":"nightly"}`)
	if badChannel.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid channel, got %d %s", badChannel.Code, badChannel.Body)
	}
	badBranchPreview := doUpdate(router, http.MethodGet, "/api/system/update/branches?proxy=ftp://127.0.0.1:21", "")
	if badBranchPreview.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid preview proxy, got %d %s", badBranchPreview.Code, badBranchPreview.Body)
	}

	// Default channel before configuration is "stable".
	initialStatus := doUpdate(router, http.MethodGet, "/api/system/update", "")
	if initialStatus.Code != http.StatusOK || !strings.Contains(initialStatus.Body.String(), `"channel":"stable"`) {
		t.Fatalf("default update channel must be stable, got: %s", initialStatus.Body)
	}

	// Save SCP-style SSH repository + beta channel + branch + authenticated proxy.
	w := doUpdate(router, http.MethodPost, "/api/system/update/source",
		`{"repo":"git@github.com:Sycun/CyberStrikeAI.git","channel":"beta","branch":"main","proxy":"http://alice:s3cr3t@192.168.1.2:7890"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("SaveSource status = %d body = %s", w.Code, w.Body)
	}
	if strings.Contains(w.Body.String(), "s3cr3t") || !strings.Contains(w.Body.String(), `"http://********@192.168.1.2:7890"`) ||
		!strings.Contains(w.Body.String(), `"channel":"beta"`) {
		t.Fatalf("SaveSource response must expose channel=beta and redact proxy credentials: %s", w.Body)
	}

	statusResp := doUpdate(router, http.MethodGet, "/api/system/update", "")
	if statusResp.Code != http.StatusOK || strings.Contains(statusResp.Body.String(), "s3cr3t") ||
		!strings.Contains(statusResp.Body.String(), `"http://********@192.168.1.2:7890"`) {
		t.Fatalf("GET /api/system/update must expose redacted proxy only: %s", statusResp.Body)
	}

	loaded, err := config.LoadUpdateConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Repo != "git@github.com:Sycun/CyberStrikeAI.git" || loaded.Branch != "main" || loaded.Proxy != "http://alice:s3cr3t@192.168.1.2:7890" {
		t.Fatalf("persisted config = %+v, want raw proxy stored on disk", loaded)
	}

	// Echoing the redacted proxy back when editing branch must preserve stored credentials.
	w2 := doUpdate(router, http.MethodPost, "/api/system/update/source",
		`{"repo":"git@github.com:Sycun/CyberStrikeAI.git","branch":"release","proxy":"http://********@192.168.1.2:7890"}`)
	if w2.Code != http.StatusOK {
		t.Fatalf("SaveSource with echoed masked proxy failed: %d %s", w2.Code, w2.Body)
	}
	loaded, err = config.LoadUpdateConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Branch != "release" || loaded.Proxy != "http://alice:s3cr3t@192.168.1.2:7890" {
		t.Fatalf("masked proxy round-trip lost credentials: %+v", loaded)
	}

	// Clearing back to default stable removes the update section cleanly.
	w3 := doUpdate(router, http.MethodPost, "/api/system/update/source", `{"repo":"","channel":"stable","branch":"","proxy":""}`)
	if w3.Code != http.StatusOK {
		t.Fatalf("clearing update source failed: %d %s", w3.Code, w3.Body)
	}
	rawYAML, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawYAML), "update:") || strings.Contains(string(rawYAML), "s3cr3t") {
		t.Fatalf("clearing all fields should remove update section from YAML:\n%s", rawYAML)
	}
}
