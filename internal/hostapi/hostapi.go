// Package hostapi mirrors the parts of the plugin contract of CLIProxyAPI
// v8.0.77 that wiretap uses: method names, schema version, the registration
// and the payloads of the request, response, stream-chunk and lifecycle
// hooks. The host's own packages (sdk/pluginapi, sdk/pluginabi) import an
// alpha JSON library, which would then run inside the proxy process; this
// package has no imports beyond the standard library.
//
// On the wire the host serialises the pluginapi structs without JSON tags,
// so the member names are the Go field names (RequestID, Body, ChunkIndex);
// []byte travels as Base64. Each payload is wrapped in an rpc_* struct that
// adds host_callback_id. Fields wiretap does not read are left out, which
// encoding/json skips.
//
// Source: internal/pluginhost/rpc_schema.go, sdk/pluginapi/types.go and
// sdk/pluginabi/types.go at tag v8.0.77.
package hostapi

import (
	"encoding/json"
	"net/http"
	"time"
)

// ABIVersion is the C ABI shape the host expects in cliproxy_plugin_api.
const ABIVersion uint32 = 1

// SchemaVersion is the RPC contract this plugin declares. From 3 on the host
// leaves OriginalRequest and RequestBody off payload chunks, from 5 also
// HistoryChunks (up to 64 chunks and 1 MiB that would otherwise be copied on
// every chunk). 5 lies well below the 10 of v8.0.77; a host rejects only a
// plugin whose schema is above its own.
const SchemaVersion uint32 = 5

// Method names, sdk/pluginabi/types.go.
const (
	MethodPluginRegister    = "plugin.register"
	MethodPluginQuiesce     = "plugin.quiesce"
	MethodPluginReconfigure = "plugin.reconfigure"
	MethodPluginShutdown    = "plugin.shutdown"

	MethodRequestInterceptBefore       = "request.intercept_before"
	MethodRequestInterceptAfter        = "request.intercept_after"
	MethodRequestComplete              = "request.complete"
	MethodResponseInterceptAfter       = "response.intercept_after"
	MethodResponseInterceptStreamChunk = "response.intercept_stream_chunk"

	MethodHostLog = "host.log"
)

// StreamChunkHeaderInitIndex marks the header-only call that opens a stream.
const StreamChunkHeaderInitIndex = -1

// Envelope wraps every answer of the plugin and of the host.
type Envelope struct {
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *Error          `json:"error,omitempty"`
}

// Error is the failure member of an Envelope.
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// LifecycleRequest is the payload of plugin.register and plugin.reconfigure.
// ConfigYAML is the plugin's own block under plugins.configs, re-serialised by
// the host with yaml.v3, including enabled and priority.
type LifecycleRequest struct {
	ConfigYAML    []byte `json:"config_yaml"`
	SchemaVersion uint32 `json:"schema_version"`
}

// Registration answers plugin.register.
type Registration struct {
	SchemaVersion uint32       `json:"schema_version"`
	Metadata      Metadata     `json:"metadata"`
	Capabilities  Capabilities `json:"capabilities"`
}

// Metadata describes the plugin; pluginapi.Metadata has no JSON tags. The
// host drops a registration in which any of the four is blank
// (validPlugin in internal/pluginhost/host.go).
type Metadata struct {
	Name             string
	Version          string
	Author           string
	GitHubRepository string
	ConfigFields     []ConfigField
}

// ConfigField describes one key of the plugin's block for the management
// center, pluginapi.ConfigField.
type ConfigField struct {
	Name        string
	Type        string
	EnumValues  []string
	Description string
}

// WiretapMetadata is wiretap's metadata, shown by the host in its management
// view. GitHubRepository is the full repository URL, as in the Go example
// plugins that ship with the host at tag v8.0.77.
func WiretapMetadata(version string) Metadata {
	return Metadata{
		Name:             "wiretap",
		Version:          version,
		Author:           "ToS0",
		GitHubRepository: "https://github.com/ToS0/cpa-wiretap",
		ConfigFields: []ConfigField{
			{Name: "file", Type: "string", Description: "Current wire log. Empty: wiretap/wire.jsonl next to the installed library. A relative path counts from the proxy's working directory."},
			{Name: "max_size_mb", Type: "integer", Description: "Rotate the file at this size; it also rotates daily. Default 50."},
			{Name: "max_files", Type: "integer", Description: "Files kept, the current one included. Default 5."},
			{Name: "max_age_days", Type: "integer", Description: "Delete older rotated files. Default 7."},
			{Name: "thinking", Type: "enum", EnumValues: []string{"text", "length"}, Description: "Record thinking as text (default) or only its length."},
			{Name: "formats", Type: "array", Description: "Client formats to record. Default [claude], Anthropic Messages."},
			{Name: "buffer_mb", Type: "integer", Description: "Queue in front of the writer; when it is full, events are dropped and counted. Default 64."},
		},
	}
}

// Capabilities are the flags the host reads from the registration; the JSON
// names are fixed by rpcCapabilities. The host calls only announced hooks.
type Capabilities struct {
	RequestInterceptor     bool `json:"request_interceptor"`
	RequestLifecyclePlugin bool `json:"request_lifecycle_plugin"`
	ResponseInterceptor    bool `json:"response_interceptor"`
	StreamChunkInterceptor bool `json:"response_stream_interceptor"`
}

// RequestInterceptRequest is the payload of both request hooks.
type RequestInterceptRequest struct {
	RequestID      string
	TraceID        string
	SourceFormat   string
	ToFormat       string
	Model          string
	RequestedModel string
	Stream         bool
	Headers        http.Header
	Body           []byte
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

// RequestInterceptResponse is the answer of a request hook. wiretap always
// sends the empty one: no path, no headers, no body, no termination.
type RequestInterceptResponse struct{}

// ResponseInterceptRequest is the payload of the non-streaming response hook.
type ResponseInterceptRequest struct {
	RequestID      string
	SourceFormat   string
	Model          string
	RequestedModel string
	Stream         bool
	Body           []byte
	StatusCode     int
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

// ResponseInterceptResponse is the answer of the response hook; empty means
// unchanged.
type ResponseInterceptResponse struct{}

// StreamChunkInterceptRequest is the payload of the stream-chunk hook.
type StreamChunkInterceptRequest struct {
	RequestID      string
	SourceFormat   string
	Model          string
	RequestedModel string
	Body           []byte
	ChunkIndex     int
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

// StreamChunkInterceptResponse is the answer of the stream-chunk hook; empty
// means unchanged and not dropped.
type StreamChunkInterceptResponse struct{}

// RequestCompletion is the payload of request.complete, sent after success,
// failure, rejection or cancellation.
type RequestCompletion struct {
	RequestID      string
	TraceID        string
	SourceFormat   string
	Model          string
	RequestedModel string
	Stream         bool
	Outcome        string
	StatusCode     int
	Error          string
	StartedAt      time.Time
	CompletedAt    time.Time
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

// HostLogRequest is the payload of the host.log callback.
type HostLogRequest struct {
	HostCallbackID string         `json:"host_callback_id,omitempty"`
	Level          string         `json:"level"`
	Message        string         `json:"message"`
	Fields         map[string]any `json:"fields,omitempty"`
}
