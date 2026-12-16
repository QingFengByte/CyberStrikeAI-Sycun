// Package agentruntime defines the host-owned, framework-independent Agent protocol.
package agentruntime

import (
	"context"
	"encoding/json"
)

const ProtocolVersion = 1

// PiSDKVersion is the pinned Pi SDK version the worker must report as ready.
const PiSDKVersion = "1.10.0"

type Model struct {
	ChannelID       string            `json:"channelId,omitempty"`
	ChannelName     string            `json:"channelName,omitempty"`
	Provider        string            `json:"provider"`
	API             string            `json:"api,omitempty"`
	ID              string            `json:"id"`
	BaseURL         string            `json:"baseUrl"`
	APIKey          string            `json:"apiKey"`
	Headers         map[string]string `json:"headers,omitempty"`
	ContextWindow   int               `json:"contextWindow"`
	MaxTokens       int               `json:"maxTokens"`
	Temperature     *float64          `json:"temperature,omitempty"`
	ImageInput       *bool             `json:"imageInput,omitempty"`
	Reasoning        *bool             `json:"reasoning,omitempty"`
	Thinking         string            `json:"thinking,omitempty"`
	ThinkingLevelMap map[string]any    `json:"thinkingLevelMap,omitempty"`
	ExtraFields      map[string]any    `json:"extraFields,omitempty"`
	Compat          map[string]any    `json:"compat,omitempty"`
	InputBudget     int               `json:"inputBudget,omitempty"`
	CompactToolJSON bool              `json:"compactToolJSON,omitempty"`
}

type Tool struct {
	Name             string          `json:"name"`
	Description      string          `json:"description"`
	Parameters       map[string]any  `json:"parameters"`
	OutputSchema     map[string]any  `json:"outputSchema,omitempty"`
	Annotations      map[string]bool `json:"annotations,omitempty"`
	Exposure         string          `json:"exposure,omitempty"`
	Namespace        string          `json:"namespace,omitempty"`
	PromptSnippet    string          `json:"promptSnippet,omitempty"`
	PromptGuidelines []string        `json:"promptGuidelines,omitempty"`
	ExecutionMode    string          `json:"executionMode,omitempty"`
}

// NativeWorkflow opts a background assessment into Pi's native lifecycle hooks.
// Other callers keep their existing execution policy.
type NativeWorkflow struct {
	Receipts       []NativeReceipt `json:"receipts,omitempty"`
	ResumeRequired bool            `json:"resumeRequired,omitempty"`
	Context        string          `json:"context,omitempty"`
	CompletionTool string          `json:"completionTool"`
	CheckpointTool string          `json:"checkpointTool,omitempty"`
	SegmentSeconds int             `json:"segmentSeconds,omitempty"`
	WrapupPrompt   string          `json:"wrapupPrompt,omitempty"`
	WrapupTurns    int             `json:"wrapupTurns,omitempty"`
	SkillPaths     []string        `json:"skillPaths,omitempty"`
}

type Image struct {
	MIMEType string `json:"mimeType"`
	Data     []byte `json:"data"`
}

type Request struct {
	DiagnosticBytes int             `json:"diagnosticBytes,omitempty"`
	NativeWorkflow  *NativeWorkflow `json:"nativeWorkflow,omitempty"`
	GenerateOnly    bool            `json:"generateOnly,omitempty"`
	RunID           string          `json:"runId"`
	ConversationID  string          `json:"conversationId"`
	WorkingDir      string          `json:"workingDir,omitempty"`
	SystemPrompt    string          `json:"systemPrompt"`
	// SystemPromptDynamic is appended verbatim, including its leading separator.
	SystemPromptDynamic  string          `json:"systemPromptDynamic,omitempty"`
	Message              string          `json:"message"`
	Images               []Image         `json:"images,omitempty"`
	History              json.RawMessage `json:"history,omitempty"`
	Model                Model           `json:"model"`
	FallbackModels       []Model         `json:"fallbackModels,omitempty"`
	RetryMax             int             `json:"retryMax,omitempty"`
	RetryMaxDelayMS      int             `json:"retryMaxDelayMs,omitempty"`
	Tools                []Tool          `json:"tools"`
	SkillPaths           []string        `json:"skillPaths,omitempty"`
	SkillToolName        string          `json:"skillToolName,omitempty"`
	ToolSearch           bool            `json:"toolSearch"`
	ToolSearchMinTools   int             `json:"toolSearchMinTools,omitempty"`
	AlwaysVisibleTools   []string        `json:"alwaysVisibleTools,omitempty"`
	Codemode             bool            `json:"codemode,omitempty"`
	CodemodeMode         string          `json:"codemodeMode,omitempty"`
	CodemodeInlineBudget int             `json:"codemodeInlineBudget,omitempty"`
	SessionDir           string          `json:"sessionDir,omitempty"`
	MaxTurns             int             `json:"maxTurns"`
}

type Event struct {
	Type string          `json:"type"`
	Data json.RawMessage `json:"data,omitempty"`
}

type ToolCall struct {
	Native         bool           `json:"native,omitempty"`
	SessionEntryID string         `json:"sessionEntryId,omitempty"`
	ID             string         `json:"id"`
	ProviderID     string         `json:"providerId,omitempty"`
	Name           string         `json:"name"`
	Arguments      map[string]any `json:"arguments"`
}

// ToolUsage carries out-of-band model usage (such as a delegated subagent run)
// so the parent Pi SessionManager records it via appendUsage without adding
// synthetic messages to the LLM context.
type ToolUsage struct {
	Kind        string `json:"kind,omitempty"`
	Provider    string `json:"provider,omitempty"`
	Model       string `json:"model,omitempty"`
	Note        string `json:"note,omitempty"`
	Input       int    `json:"input,omitempty"`
	Output      int    `json:"output,omitempty"`
	CacheRead   int    `json:"cacheRead,omitempty"`
	CacheWrite  int    `json:"cacheWrite,omitempty"`
	TotalTokens int    `json:"totalTokens,omitempty"`
}

type ToolResult struct {
	Content           string         `json:"content"`
	Images            []Image        `json:"images,omitempty"`
	IsError           bool           `json:"isError,omitempty"`
	ExecutionID       string         `json:"executionId,omitempty"`
	Terminate         bool           `json:"terminate,omitempty"`
	StructuredContent map[string]any `json:"structuredContent,omitempty"`
	Usage             *ToolUsage     `json:"usage,omitempty"`
}

type Result struct {
	TotalTokens int             `json:"totalTokens,omitempty"`
	Response    string          `json:"response"`
	History     json.RawMessage `json:"history"`
	Status      string          `json:"status"`
	SessionFile string          `json:"sessionFile,omitempty"`
	Error       string          `json:"error,omitempty"`
}

type ToolExecutor func(context.Context, ToolCall) (ToolResult, error)

type Control struct {
	Steer  func(string) error
	Cancel func() error
}

// NativeReceipt associates a durable result with its exact Pi assistant entry.
// Provider tool-call IDs alone are not unique across a multi-day session.
type NativeReceipt struct {
	SessionEntryID string `json:"sessionEntryId"`
	ProviderID     string `json:"providerId"`
	Name           string `json:"name"`
	Content        string `json:"content"`
	ExecutionID    string `json:"executionId,omitempty"`
	IsError        bool   `json:"isError"`
}
