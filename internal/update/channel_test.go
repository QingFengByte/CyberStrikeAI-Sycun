package update

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParseStableTagsOrderingAndFiltering(t *testing.T) {
	raw := strings.Join([]string{
		"1111111111111111111111111111111111111111\trefs/tags/v1.8.2",
		"2222222222222222222222222222222222222222\trefs/tags/v1.8.2^{}",
		"3333333333333333333333333333333333333333\trefs/tags/v1.8.10",
		"4444444444444444444444444444444444444444\trefs/tags/v1.8.5",
		"5555555555555555555555555555555555555555\trefs/tags/v1.8.5^{}",
		"6666666666666666666666666666666666666666\trefs/tags/v1.9.0-beta.1",
		"7777777777777777777777777777777777777777\trefs/tags/v1.9.0-rc1",
		"8888888888888888888888888888888888888888\trefs/tags/v2.0.0-alpha",
		"9999999999999999999999999999999999999999\trefs/tags/archive/local-main-20261103",
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\trefs/tags/v1.7.24",
	}, "\n")

	got := parseStableTagsFromLsRemote(raw)
	want := []string{"v1.8.10", "v1.8.5", "v1.8.2", "v1.7.24"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parseStableTagsFromLsRemote = %v, want %v", got, want)
	}
}

func TestStableChannelRefusesUntaggedRepositoryWithoutSilentBetaPull(t *testing.T) {
	requireGit(t)
	tr := newTree(t)
	tr.upstreamCommit(t, "untagged dev work", map[string]string{
		"internal_service.go": "package service\n\nconst Version = \"dev\"\n",
	})

	stableOpts := Options{
		Root:       tr.install,
		Repo:       tr.upstream,
		Channel:    ChannelStable,
		BinaryName: "none",
	}
	snap, err := Check(context.Background(), stableOpts)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(snap.CheckError, "尚未发布正式版标签") || !strings.Contains(snap.CheckError, "Beta 版") {
		t.Fatalf("expected untagged repo diagnostic in stable channel, got: %q", snap.CheckError)
	}
	if _, err := Apply(context.Background(), stableOpts, nil); asReason(err) != "check_failed" {
		t.Fatalf("Apply on untagged repo in stable channel must fail with check_failed, got: %v", err)
	}
}

func TestStableAndBetaChannelLifecycleAndConfirmedDowngrade(t *testing.T) {
	requireGit(t)
	ctx := context.Background()
	tr := newTree(t)

	// Tag initial commit as annotated v1.8.2 in upstream and sync install to it.
	writeFile(t, filepath.Join(tr.upstream, "config.example.yaml"), "version: \"v1.8.2\"\n")
	mustGit(t, tr.upstream, "add", ".")
	mustGit(t, tr.upstream, "-c", "user.email=t@example.com", "-c", "user.name=T", "commit", "-q", "-m", "release v1.8.2")
	mustGit(t, tr.upstream, "-c", "user.email=t@example.com", "-c", "user.name=T", "tag", "-a", "v1.8.2", "-m", "Release v1.8.2")
	mustGit(t, tr.install, "pull", "-q", "--ff-only")
	writeFile(t, filepath.Join(tr.install, "config.yaml"), "version: \"v1.8.2\"\nserver:\n  port: 8088\n")
	writeFile(t, filepath.Join(tr.install, "roles", "shipped.yaml"), "name: shipped\ndescription: operator customized\n")

	// Publish stable release v1.8.5 (2 commits).
	tr.upstreamCommit(t, "feat: add stable feature", map[string]string{
		"internal_service.go": "package service\n\nconst Version = \"1.8.5\"\n",
	})
	tr.upstreamCommit(t, "chore(release): v1.8.5", map[string]string{
		"config.example.yaml": "version: \"v1.8.5\"\n",
	})
	mustGit(t, tr.upstream, "-c", "user.email=t@example.com", "-c", "user.name=T", "tag", "-a", "v1.8.5", "-m", "Release v1.8.5")
	v185Commit := mustGit(t, tr.upstream, "rev-parse", "v1.8.5^{commit}")

	// Publish a pre-release tag and 2 further Beta development commits on main.
	tr.upstreamCommit(t, "feat: experimental beta step 1", map[string]string{
		"beta_only.txt": "beta-1\n",
	})
	mustGit(t, tr.upstream, "-c", "user.email=t@example.com", "-c", "user.name=T", "tag", "-a", "v1.9.0-beta.1", "-m", "Pre-release beta")
	tr.upstreamCommit(t, "feat: experimental beta step 2", map[string]string{
		"beta_only.txt":       "beta-2\n",
		"config.example.yaml": "version: \"v1.9.0-dev\"\n",
	})
	betaTipCommit := mustGit(t, tr.upstream, "rev-parse", "main")

	// 1. Stable channel updates ONLY to v1.8.5, skipping v1.9.0-beta.1 and main's tip.
	stableOpts := Options{
		Root:       tr.install,
		Repo:       tr.upstream,
		Channel:    ChannelStable,
		BinaryName: "none",
	}
	snap, err := Check(ctx, stableOpts)
	if err != nil {
		t.Fatal(err)
	}
	if snap.CheckError != "" {
		t.Fatalf("stable Check failed: %s", snap.CheckError)
	}
	if snap.TargetTag != "v1.8.5" || !snap.UpdateAvailable || snap.ChannelDowngrade || snap.Behind != 2 {
		t.Fatalf("unexpected stable snapshot: tag=%q available=%v downgrade=%v behind=%d",
			snap.TargetTag, snap.UpdateAvailable, snap.ChannelDowngrade, snap.Behind)
	}
	if _, err := Apply(ctx, stableOpts, nil); err != nil {
		t.Fatalf("stable Apply failed: %v", err)
	}
	if got := mustGit(t, tr.install, "rev-parse", "HEAD"); got != v185Commit {
		t.Fatalf("HEAD after stable update = %s, want v1.8.5 commit %s", got, v185Commit)
	}
	if branch := mustGit(t, tr.install, "rev-parse", "--abbrev-ref", "HEAD"); branch != "main" {
		t.Fatalf("stable update must keep local branch main (not detach HEAD), got %q", branch)
	}
	if _, err := os.Stat(filepath.Join(tr.install, "beta_only.txt")); !os.IsNotExist(err) {
		t.Fatal("beta_only.txt must not exist on stable v1.8.5")
	}

	// 2. Switching to Beta channel pulls the latest development commits on main.
	betaOpts := Options{
		Root:       tr.install,
		Repo:       tr.upstream,
		Channel:    ChannelBeta,
		BinaryName: "none",
	}
	betaSnap, err := Check(ctx, betaOpts)
	if err != nil {
		t.Fatal(err)
	}
	if !betaSnap.UpdateAvailable || betaSnap.Behind != 2 || betaSnap.TargetBranch != "main" {
		t.Fatalf("unexpected beta snapshot: %+v", betaSnap)
	}
	if _, err := Apply(ctx, betaOpts, nil); err != nil {
		t.Fatalf("beta Apply failed: %v", err)
	}
	if got := mustGit(t, tr.install, "rev-parse", "HEAD"); got != betaTipCommit {
		t.Fatalf("HEAD after beta update = %s, want beta tip %s", got, betaTipCommit)
	}
	if data, err := os.ReadFile(filepath.Join(tr.install, "beta_only.txt")); err != nil || string(data) != "beta-2\n" {
		t.Fatalf("expected beta_only.txt=beta-2, got %q %v", string(data), err)
	}

	// 3. Returning from Beta to Stable requires explicit AllowDowngrade confirmation.
	downSnap, err := Check(ctx, stableOpts)
	if err != nil {
		t.Fatal(err)
	}
	if !downSnap.ChannelDowngrade || !downSnap.UpdateAvailable || downSnap.TargetTag != "v1.8.5" || downSnap.Ahead != 2 {
		t.Fatalf("expected channelDowngrade to v1.8.5 (ahead=2), got: %+v", downSnap)
	}
	if _, err := Apply(ctx, stableOpts, nil); asReason(err) != "downgrade_confirm_required" {
		t.Fatalf("unconfirmed downgrade must fail with downgrade_confirm_required, got: %v", err)
	}
	if _, err := os.Stat(filepath.Join(tr.install, "beta_only.txt")); err != nil {
		t.Fatal("unconfirmed downgrade must not touch working tree")
	}

	// Dirty product source edits still block even when AllowDowngrade is true.
	writeFile(t, filepath.Join(tr.install, "internal_service.go"), "package service\n// dirty edit\n")
	confirmedOpts := stableOpts
	confirmedOpts.AllowDowngrade = true
	if _, err := Apply(ctx, confirmedOpts, nil); asReason(err) != "local_source_edits" {
		t.Fatalf("dirty source must refuse confirmed downgrade with local_source_edits, got: %v", err)
	}
	mustGit(t, tr.install, "checkout", "--", "internal_service.go")

	// Clean confirmed downgrade resets back to v1.8.5 while keeping protected operator content.
	res, err := Apply(ctx, confirmedOpts, nil)
	if err != nil {
		t.Fatalf("confirmed downgrade Apply failed: %v", err)
	}
	if res.TargetTag != "v1.8.5" {
		t.Fatalf("res.TargetTag = %q, want v1.8.5", res.TargetTag)
	}
	if got := mustGit(t, tr.install, "rev-parse", "HEAD"); got != v185Commit {
		t.Fatalf("HEAD after confirmed downgrade = %s, want v1.8.5 %s", got, v185Commit)
	}
	if branch := mustGit(t, tr.install, "rev-parse", "--abbrev-ref", "HEAD"); branch != "main" {
		t.Fatalf("branch after confirmed downgrade = %q, want main", branch)
	}
	if _, err := os.Stat(filepath.Join(tr.install, "beta_only.txt")); !os.IsNotExist(err) {
		t.Fatal("beta_only.txt should be gone after returning to v1.8.5")
	}
	if roleData, err := os.ReadFile(filepath.Join(tr.install, "roles", "shipped.yaml")); err != nil || !strings.Contains(string(roleData), "operator customized") {
		t.Fatalf("protected role file lost operator customization: %q %v", string(roleData), err)
	}
	if cfgData, err := os.ReadFile(filepath.Join(tr.install, "config.yaml")); err != nil || !strings.Contains(string(cfgData), `version: "v1.8.5"`) {
		t.Fatalf("config.yaml version did not sync back to v1.8.5: %q %v", string(cfgData), err)
	}
}

func TestAdoptInStableChannelChecksOutLatestReleaseTag(t *testing.T) {
	requireGit(t)
	ctx := context.Background()
	tr := newTree(t)

	mustGit(t, tr.upstream, "-c", "user.email=t@example.com", "-c", "user.name=T", "tag", "-a", "v1.8.5", "-m", "Release v1.8.5")
	v185Commit := mustGit(t, tr.upstream, "rev-parse", "v1.8.5^{commit}")

	tr.upstreamCommit(t, "unreleased post-tag work", map[string]string{
		"unreleased.txt": "wip\n",
	})

	plainDir := t.TempDir()
	writeFile(t, filepath.Join(plainDir, "config.yaml"), "server:\n  port: 9090\n")

	adoptOpts := Options{
		Root:       plainDir,
		Repo:       tr.upstream,
		Channel:    ChannelStable,
		BinaryName: "none",
	}
	plan, err := Preview(ctx, adoptOpts)
	if err != nil {
		t.Fatalf("Preview in stable channel failed: %v", err)
	}
	if plan.Tag != "v1.8.5" || plan.Channel != ChannelStable {
		t.Fatalf("unexpected AdoptPlan: tag=%q channel=%q", plan.Tag, plan.Channel)
	}
	if _, err := Adopt(ctx, adoptOpts, nil); err != nil {
		t.Fatalf("Adopt in stable channel failed: %v", err)
	}
	if got := mustGit(t, plainDir, "rev-parse", "HEAD"); got != v185Commit {
		t.Fatalf("adopted HEAD = %s, want v1.8.5 %s", got, v185Commit)
	}
	if _, err := os.Stat(filepath.Join(plainDir, "unreleased.txt")); !os.IsNotExist(err) {
		t.Fatal("stable adoption must not check out unreleased post-tag files")
	}
}
