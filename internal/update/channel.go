package update

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	// ChannelStable follows the newest stable semantic version tag (vX.Y.Z), ignoring
	// unreleased commits on development branches and pre-release tags (-beta/-rc/-alpha).
	ChannelStable = "stable"
	// ChannelBeta follows the tip commit of the target branch (default branch or update.branch).
	ChannelBeta = "beta"
)

var stableTagPattern = regexp.MustCompile(`^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:\.(0|[1-9][0-9]*))?$`)

// NormalizeChannel canonicalizes an update channel identifier.
func NormalizeChannel(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

// ValidChannel reports whether s is a supported update channel ("stable" or "beta").
func ValidChannel(s string) bool {
	switch NormalizeChannel(s) {
	case ChannelStable, ChannelBeta:
		return true
	default:
		return false
	}
}

type parsedSemver struct {
	raw   string
	parts [4]int
	count int
	hasV  bool
}

func parseStableTag(tag string) (parsedSemver, bool) {
	if !ValidName(tag) {
		return parsedSemver{}, false
	}
	m := stableTagPattern.FindStringSubmatch(tag)
	if m == nil {
		return parsedSemver{}, false
	}
	out := parsedSemver{
		raw:   tag,
		count: 3,
		hasV:  strings.HasPrefix(tag, "v"),
	}
	for i := 0; i < 3; i++ {
		n, err := strconv.Atoi(m[i+1])
		if err != nil {
			return parsedSemver{}, false
		}
		out.parts[i] = n
	}
	if m[4] != "" {
		n, err := strconv.Atoi(m[4])
		if err != nil {
			return parsedSemver{}, false
		}
		out.parts[3] = n
		out.count = 4
	}
	return out, true
}

// compareParsedSemver returns >0 if a is newer than b, <0 if older, 0 if identical.
func compareParsedSemver(a, b parsedSemver) int {
	for i := 0; i < 4; i++ {
		if a.parts[i] != b.parts[i] {
			if a.parts[i] > b.parts[i] {
				return 1
			}
			return -1
		}
	}
	if a.count != b.count {
		if a.count > b.count {
			return 1
		}
		return -1
	}
	if a.hasV != b.hasV {
		if a.hasV {
			return 1
		}
		return -1
	}
	return strings.Compare(a.raw, b.raw)
}

// parseStableTagsFromLsRemote extracts and sorts stable release tags (newest first) from
// `git ls-remote --tags` output, handling both lightweight and annotated (`^{}`) tags.
func parseStableTagsFromLsRemote(out string) []string {
	seen := map[string]parsedSemver{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "ref:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		rawRef, ok := strings.CutPrefix(fields[1], "refs/tags/")
		if !ok {
			continue
		}
		name, _ := strings.CutSuffix(rawRef, "^{}")
		sv, ok := parseStableTag(name)
		if !ok {
			continue
		}
		seen[name] = sv
	}
	if len(seen) == 0 {
		return nil
	}
	items := make([]parsedSemver, 0, len(seen))
	for _, sv := range seen {
		items = append(items, sv)
	}
	sort.Slice(items, func(i, j int) bool {
		return compareParsedSemver(items[i], items[j]) > 0
	})
	tags := make([]string, len(items))
	for i, item := range items {
		tags[i] = item.raw
	}
	return tags
}

// ListStableTags queries the update source for published stable semantic version tags
// (vX.Y.Z), sorted newest-first, without modifying the working tree.
func ListStableTags(ctx context.Context, opts Options) (string, []string, error) {
	root, err := opts.installRoot()
	if err != nil {
		return "", nil, err
	}
	repo := opts.repoURL()
	if !ValidRemoteURL(repo) {
		return "", nil, fmt.Errorf("配置的更新源仓库地址不合法")
	}
	proxy := strings.TrimSpace(opts.Proxy)
	if proxy != "" && !ValidProxyURL(proxy) {
		return "", nil, fmt.Errorf("配置的更新代理地址不合法（只允许 http/https/socks5/socks5h://host:port）")
	}
	tags, err := queryStableTags(ctx, root, repo, proxy)
	if err != nil {
		return "", nil, err
	}
	if len(tags) == 0 {
		return "", []string{}, nil
	}
	return tags[0], tags, nil
}

func queryStableTags(ctx context.Context, root, source, proxy string) ([]string, error) {
	out, err := gitNetworkCmd(ctx, root, proxy, source, "ls-remote", "--tags", source)
	if err != nil {
		return nil, fmt.Errorf("%s", formatRemoteAccessError("无法读取更新源版本标签", source, proxy, err))
	}
	return parseStableTagsFromLsRemote(out), nil
}

func resolveLatestStableTag(ctx context.Context, root, source, proxy string) (string, error) {
	tags, err := queryStableTags(ctx, root, source, proxy)
	if err != nil {
		return "", err
	}
	if len(tags) == 0 {
		return "", &Error{
			Reason:  "no_stable_tags",
			Message: fmt.Sprintf("更新源仓库 %s 尚未发布正式版标签（vX.Y.Z）；如需跟随分支最新开发提交，请在「更新源」将更新通道切换为「Beta 版」", source),
		}
	}
	return tags[0], nil
}
