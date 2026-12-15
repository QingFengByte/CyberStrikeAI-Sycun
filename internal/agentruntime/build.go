package agentruntime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

const (
	maxRetainedRuntimeBundles = 3
	minRuntimeBundlePruneAge  = 15 * time.Minute
)

func runtimeSourceFiles(root string) ([]string, error) {
	files := []string{"package.json", "package-lock.json", "tsconfig.json"}
	err := filepath.WalkDir(filepath.Join(root, "src"), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("runtime source must not be a symlink: %s", path)
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		files = append(files, filepath.ToSlash(rel))
		return nil
	})
	sort.Strings(files)
	return files, err
}

func SourceFingerprint(root string) (string, error) {
	files, err := runtimeSourceFiles(root)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	for _, file := range files {
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(file)))
		if err != nil {
			return "", err
		}
		h.Write([]byte(file))
		h.Write([]byte{0})
		h.Write(b)
		h.Write([]byte{0})
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

// PreparePiRuntime publishes an immutable source-addressed worker bundle. Source rollback
// selects the prior bundle automatically; an active worker keeps its original dependencies.
func PreparePiRuntime(ctx context.Context, root string) (string, error) {
	return preparePiRuntime(ctx, root, "")
}

// PreparePiRuntimeWithEnv publishes a Pi worker bundle using baseEnv when non-empty (for
// example, carrying an explicit update proxy into `npm ci` under systemd).
func PreparePiRuntimeWithEnv(ctx context.Context, root string, baseEnv []string) (string, error) {
	return preparePiRuntimeWithEnv(ctx, root, "", baseEnv)
}

func preparePiRuntime(ctx context.Context, root, node string) (string, error) {
	return preparePiRuntimeWithEnv(ctx, root, node, nil)
}

func preparePiRuntimeWithEnv(ctx context.Context, root, node string, baseEnv []string) (string, error) {
	root, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	fingerprint, err := SourceFingerprint(root)
	if err != nil {
		return "", err
	}
	cache := filepath.Join(root, ".builds")
	dest := filepath.Join(cache, fingerprint)
	worker := filepath.Join(dest, "dist", "worker.js")
	readyMarker := filepath.Join(dest, ".ready")
	if _, err := os.Stat(readyMarker); err == nil {
		if _, err = os.Stat(worker); err == nil {
			now := time.Now()
			_ = os.Chtimes(readyMarker, now, now)
			pruneRuntimeBundles(cache, fingerprint, maxRetainedRuntimeBundles, minRuntimeBundlePruneAge)
			return worker, nil
		}
	}
	if err = os.MkdirAll(cache, 0o700); err != nil {
		return "", err
	}
	stage, err := os.MkdirTemp(cache, ".staging-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(stage)
	files, err := runtimeSourceFiles(root)
	if err != nil {
		return "", err
	}
	for _, name := range files {
		body, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(name)))
		if err != nil {
			return "", err
		}
		path := filepath.Join(stage, filepath.FromSlash(name))
		if err = os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return "", err
		}
		if err = os.WriteFile(path, body, 0o600); err != nil {
			return "", err
		}
	}
	if node == "" {
		node = "node"
	}
	if node, err = exec.LookPath(node); err != nil {
		return "", fmt.Errorf("Pi requires Node.js >=22.19: %w", err)
	}
	check := exec.CommandContext(ctx, node, "-e", `const [a,b]=process.versions.node.split('.').map(Number);process.exit(a>22||(a===22&&b>=19)?0:1)`)
	if err = check.Run(); err != nil {
		return "", fmt.Errorf("Pi requires Node.js >=22.19")
	}
	for _, args := range [][]string{{"ci", "--ignore-scripts", "--no-audit", "--no-fund"}, {"run", "build"}} {
		cmd := exec.CommandContext(ctx, "npm", args...)
		if runtime.GOOS == "windows" {
			cmd = exec.CommandContext(ctx, "cmd.exe", append([]string{"/d", "/c", "npm"}, args...)...)
		}
		cmd.Dir = stage
		env := baseEnv
		if len(env) == 0 {
			env = os.Environ()
		}
		cmd.Env = append(append([]string(nil), env...), "PATH="+filepath.Dir(node)+string(os.PathListSeparator)+os.Getenv("PATH"))
		var output bytes.Buffer
		cmd.Stdout = &output
		cmd.Stderr = &output
		if err = cmd.Run(); err != nil {
			msg := strings.TrimSpace(output.String())
			if len(msg) > 4000 {
				msg = msg[len(msg)-4000:]
			}
			return "", fmt.Errorf("Pi runtime build failed: %w\n%s", err, msg)
		}
	}
	if _, err = os.Stat(filepath.Join(stage, "dist", "worker.js")); err != nil {
		return "", fmt.Errorf("Pi build produced no worker: %w", err)
	}
	if err = os.WriteFile(filepath.Join(stage, ".ready"), []byte(fingerprint), 0o600); err != nil {
		return "", err
	}
	if err = os.Rename(stage, dest); err != nil {
		if _, exists := os.Stat(filepath.Join(dest, ".ready")); exists == nil {
			return worker, nil
		}
		return "", err
	}
	pruneRuntimeBundles(cache, fingerprint, maxRetainedRuntimeBundles, minRuntimeBundlePruneAge)
	return worker, nil
}

func pruneRuntimeBundles(cacheDir, activeFingerprint string, keep int, minAge time.Duration) {
	if keep < 1 {
		keep = 1
	}
	entries, err := os.ReadDir(cacheDir)
	if err != nil {
		return
	}
	type bundleEntry struct {
		name    string
		modTime time.Time
	}
	var ready []bundleEntry
	for _, entry := range entries {
		name := entry.Name()
		if !entry.IsDir() || strings.HasPrefix(name, ".") {
			continue
		}
		info, err := os.Stat(filepath.Join(cacheDir, name, ".ready"))
		if err != nil {
			continue
		}
		ready = append(ready, bundleEntry{name: name, modTime: info.ModTime()})
	}
	if len(ready) <= keep {
		return
	}
	sort.Slice(ready, func(i, j int) bool {
		if ready[i].name == activeFingerprint {
			return true
		}
		if ready[j].name == activeFingerprint {
			return false
		}
		return ready[i].modTime.After(ready[j].modTime)
	})
	cutoff := time.Now().Add(-minAge)
	for _, b := range ready[keep:] {
		if b.name == activeFingerprint || b.modTime.After(cutoff) {
			continue
		}
		_ = os.RemoveAll(filepath.Join(cacheDir, b.name))
	}
}
