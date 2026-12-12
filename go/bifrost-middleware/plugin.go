package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
)

const PluginName = "ai-guardian-bifrost"

var errUnsupported = errors.New("unsupported Bifrost operation")

var activeClient *daemonClient

// Init is the symbol loaded by Bifrost's native plugin loader. Bifrost passes
// its opaque plugin configuration here; daemon connectivity is intentionally
// selected only from the protected process environment.
func Init(_ any) error {
	client, err := newDaemonClientFromEnvironment()
	if err != nil {
		return err
	}
	activeClient = client
	return nil
}

func GetName() string { return PluginName }

func Cleanup() error {
	activeClient = nil
	return nil
}

func PreRequestHook(_ *schemas.BifrostContext, _ *schemas.BifrostRequest) error {
	return nil
}

func PreLLMHook(_ *schemas.BifrostContext, request *schemas.BifrostRequest) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
	client, err := currentClient()
	if err != nil {
		return request, denyShortCircuit("ai_guardian_unavailable", "AI Guardian daemon unavailable"), nil
	}
	content, err := marshalRequest(request)
	if err != nil {
		return request, denyShortCircuit("ai_guardian_request_error", err.Error()), nil
	}
	verdict, err := client.check(content)
	if err != nil {
		if !client.failClosed {
			return request, nil, nil
		}
		return request, denyShortCircuit("ai_guardian_unavailable", "AI Guardian daemon unavailable"), nil
	}
	if err := validateVerdict(verdict); err != nil {
		if !client.failClosed {
			return request, nil, nil
		}
		return request, denyShortCircuit("ai_guardian_invalid_verdict", err.Error()), nil
	}
	if verdict.blocks() || verdict.requiresRedaction() {
		return request, denyShortCircuit("ai_guardian_denied", "AI Guardian denied the request"), nil
	}
	return request, nil, nil
}

func PostLLMHook(ctx *schemas.BifrostContext, response *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) (*schemas.BifrostResponse, *schemas.BifrostError, error) {
	if isStreamingResponse(ctx, response, bifrostErr) {
		return inspectStream(ctx, response, bifrostErr)
	}
	if bifrostErr != nil {
		if isAIGuardianError(bifrostErr) {
			return nil, bifrostErr, nil
		}
		return inspectLLMError(bifrostErr)
	}
	client, err := currentClient()
	if err != nil {
		return nil, denyError("ai_guardian_unavailable", "AI Guardian daemon unavailable"), nil
	}
	content, err := marshalResponse(response)
	if err != nil {
		return nil, denyError("ai_guardian_response_error", err.Error()), nil
	}
	verdict, err := client.check(content)
	if err != nil {
		if !client.failClosed {
			return response, nil, nil
		}
		return nil, denyError("ai_guardian_unavailable", "AI Guardian daemon unavailable"), nil
	}
	if err := validateVerdict(verdict); err != nil {
		if !client.failClosed {
			return response, nil, nil
		}
		return nil, denyError("ai_guardian_invalid_verdict", err.Error()), nil
	}
	if verdict.blocks() || verdict.requiresRedaction() {
		return nil, denyError("ai_guardian_denied", "AI Guardian denied the response"), nil
	}
	return response, nil, nil
}

// PreMCPHook is the daemon-authoritative gate for MCP request content. The
// envelope contains only operation metadata and tool/prompt/resource content;
// MCP transport headers and credentials never enter the daemon payload.
func PreMCPHook(_ *schemas.BifrostContext, request *schemas.BifrostMCPRequest) (*schemas.BifrostMCPRequest, *schemas.MCPPluginShortCircuit, error) {
	client, err := currentClient()
	if err != nil {
		return request, denyMCPShortCircuit("ai_guardian_unavailable", "AI Guardian daemon unavailable"), nil
	}
	content, err := marshalMCPRequest(request)
	if err != nil {
		return request, denyMCPShortCircuit("ai_guardian_request_error", err.Error()), nil
	}
	verdict, err := client.check(content)
	if err != nil {
		if !client.failClosed {
			return request, nil, nil
		}
		return request, denyMCPShortCircuit("ai_guardian_unavailable", "AI Guardian daemon unavailable"), nil
	}
	if err := validateVerdict(verdict); err != nil {
		if !client.failClosed {
			return request, nil, nil
		}
		return request, denyMCPShortCircuit("ai_guardian_invalid_verdict", err.Error()), nil
	}
	if verdict.blocks() || verdict.requiresRedaction() {
		return request, denyMCPShortCircuit("ai_guardian_denied", "AI Guardian denied the MCP operation"), nil
	}
	return request, nil, nil
}

func inspectLLMError(bifrostErr *schemas.BifrostError) (*schemas.BifrostResponse, *schemas.BifrostError, error) {
	client, err := currentClient()
	if err != nil {
		return nil, denyError("ai_guardian_unavailable", "AI Guardian daemon unavailable"), nil
	}
	content, err := marshalLLMError(bifrostErr)
	if err != nil {
		return nil, denyError("ai_guardian_response_error", err.Error()), nil
	}
	verdict, err := client.check(content)
	if err != nil {
		if !client.failClosed {
			return nil, bifrostErr, nil
		}
		return nil, denyError("ai_guardian_unavailable", "AI Guardian daemon unavailable"), nil
	}
	if err := validateVerdict(verdict); err != nil {
		if !client.failClosed {
			return nil, bifrostErr, nil
		}
		return nil, denyError("ai_guardian_invalid_verdict", err.Error()), nil
	}
	if verdict.blocks() || verdict.requiresRedaction() {
		return nil, denyError("ai_guardian_denied", "AI Guardian denied the provider error"), nil
	}
	return nil, bifrostErr, nil
}

func isAIGuardianError(bifrostErr *schemas.BifrostError) bool {
	if bifrostErr == nil || bifrostErr.Error == nil || bifrostErr.Error.Code == nil {
		return false
	}
	return strings.HasPrefix(*bifrostErr.Error.Code, "ai_guardian_")
}

func marshalLLMError(bifrostErr *schemas.BifrostError) (string, error) {
	if bifrostErr == nil || bifrostErr.Error == nil {
		return "", errUnsupported
	}
	return boundedJSON(struct {
		Kind  string `json:"kind"`
		Error string `json:"error"`
	}{Kind: "llm_error", Error: bifrostErr.Error.Message})
}

// PostMCPHook inspects the bounded MCP result before Bifrost returns it to the
// caller. Existing MCP errors are preserved, but only their stable error code
// is sent for inspection, never an error message that may contain credentials.
func PostMCPHook(_ *schemas.BifrostContext, response *schemas.BifrostMCPResponse, bifrostErr *schemas.BifrostError) (*schemas.BifrostMCPResponse, *schemas.BifrostError, error) {
	if isAIGuardianError(bifrostErr) {
		return response, bifrostErr, nil
	}
	client, err := currentClient()
	if err != nil {
		return response, denyError("ai_guardian_unavailable", "AI Guardian daemon unavailable"), nil
	}
	content, err := marshalMCPResponse(response, bifrostErr)
	if err != nil {
		return response, denyError("ai_guardian_response_error", err.Error()), nil
	}
	verdict, err := client.check(content)
	if err != nil {
		if !client.failClosed {
			return response, bifrostErr, nil
		}
		return response, denyError("ai_guardian_unavailable", "AI Guardian daemon unavailable"), nil
	}
	if err := validateVerdict(verdict); err != nil {
		if !client.failClosed {
			return response, bifrostErr, nil
		}
		return response, denyError("ai_guardian_invalid_verdict", err.Error()), nil
	}
	if verdict.blocks() || verdict.requiresRedaction() {
		return response, denyError("ai_guardian_denied", "AI Guardian denied the MCP result"), nil
	}
	return response, bifrostErr, nil
}

type mcpEnvelope struct {
	Kind      string `json:"kind"`
	Operation string `json:"operation"`
	Client    string `json:"client,omitempty"`
	Tool      string `json:"tool,omitempty"`
	Target    string `json:"target,omitempty"`
	Arguments any    `json:"arguments,omitempty"`
	Result    any    `json:"result,omitempty"`
	ErrorCode string `json:"error_code,omitempty"`
}

func marshalMCPRequest(request *schemas.BifrostMCPRequest) (string, error) {
	if request == nil || request.RequestType == "" {
		return "", errUnsupported
	}
	envelope := mcpEnvelope{Kind: "mcp_request", Operation: string(request.RequestType), Client: request.ClientName}
	switch {
	case request.RequestType.IsExecuteTool():
		envelope.Tool = request.GetToolName()
		envelope.Arguments = request.GetToolArguments()
	case request.BifrostMCPGetPromptRequest != nil:
		envelope.Target = request.BifrostMCPGetPromptRequest.Name
		envelope.Arguments = request.BifrostMCPGetPromptRequest.Arguments
	case request.BifrostMCPReadResourceRequest != nil:
		envelope.Target = request.BifrostMCPReadResourceRequest.URI
	case request.BifrostMCPCompleteRequest != nil:
		envelope.Arguments = request.BifrostMCPCompleteRequest.Params
	case request.RequestType != schemas.MCPRequestTypePing &&
		request.RequestType != schemas.MCPRequestTypeListTools &&
		request.RequestType != schemas.MCPRequestTypeListResources &&
		request.RequestType != schemas.MCPRequestTypeListResourceTemplates &&
		request.RequestType != schemas.MCPRequestTypeListPrompts:
		return "", fmt.Errorf("unsupported MCP operation: %s", request.RequestType)
	}
	return boundedJSON(envelope)
}

func marshalMCPResponse(response *schemas.BifrostMCPResponse, bifrostErr *schemas.BifrostError) (string, error) {
	if response == nil && bifrostErr == nil {
		return "", errUnsupported
	}
	envelope := mcpEnvelope{Kind: "mcp_response"}
	if bifrostErr != nil {
		envelope.Operation = string(bifrostErr.ExtraFields.MCPRequestType)
		envelope.Client = bifrostErr.ExtraFields.MCPClientName
		envelope.Tool = bifrostErr.ExtraFields.MCPToolName
	}
	if response != nil {
		if envelope.Operation == "" {
			envelope.Operation = string(response.ExtraFields.MCPRequestType)
		}
		if envelope.Client == "" {
			envelope.Client = response.ExtraFields.ClientName
		}
		if envelope.Tool == "" {
			envelope.Tool = response.ExtraFields.ToolName
		}
		switch {
		case response.ChatMessage != nil:
			envelope.Result = response.ChatMessage.Content
		case response.ResponsesMessage != nil:
			envelope.Result = response.ResponsesMessage
		case response.BifrostMCPGetPromptResponse != nil:
			envelope.Result = response.BifrostMCPGetPromptResponse.Prompt
		case response.BifrostMCPReadResourceResponse != nil:
			envelope.Result = response.BifrostMCPReadResourceResponse.Resource
		case response.BifrostMCPCompleteResponse != nil:
			envelope.Result = response.BifrostMCPCompleteResponse.Completion
		case response.BifrostMCPListToolsResponse != nil:
			envelope.Result = response.BifrostMCPListToolsResponse.Tools
		case response.BifrostMCPListResourcesResponse != nil:
			envelope.Result = response.BifrostMCPListResourcesResponse.Resources
		case response.BifrostMCPListResourceTemplatesResponse != nil:
			envelope.Result = response.BifrostMCPListResourceTemplatesResponse.ResourceTemplates
		case response.BifrostMCPListPromptsResponse != nil:
			envelope.Result = response.BifrostMCPListPromptsResponse.Prompts
		}
	}
	if bifrostErr != nil {
		envelope.ErrorCode = bifrostErr.ExtraFields.MCPToolName
		if envelope.ErrorCode == "" && bifrostErr.Error != nil && bifrostErr.Error.Code != nil {
			envelope.ErrorCode = *bifrostErr.Error.Code
		}
	}
	if envelope.Operation == "" {
		return "", errUnsupported
	}
	return boundedJSON(envelope)
}

func denyMCPShortCircuit(code, message string) *schemas.MCPPluginShortCircuit {
	return &schemas.MCPPluginShortCircuit{Error: denyError(code, message)}
}

// HTTPTransportStreamChunkHook rejects any replay not approved by PostLLMHook,
// including Bifrost's forced drain when a provider closes an incomplete stream.
func HTTPTransportStreamChunkHook(ctx *schemas.BifrostContext, _ *schemas.HTTPRequest, chunk *schemas.BifrostStreamChunk) (*schemas.BifrostStreamChunk, error) {
	if ctx != nil && ctx.Err() != nil {
		return denyStream(ctx, "ai_guardian_stream_cancelled", "AI Guardian streaming inspection cancelled")
	}
	if chunk == nil {
		return denyStream(ctx, "ai_guardian_stream_error", "AI Guardian received an invalid stream chunk")
	}
	if chunk.BifrostError != nil {
		code, message := "ai_guardian_stream_error", "AI Guardian cannot approve an incomplete response"
		if ctx != nil {
			if state, ok := ctx.TrustedValue(streamStateKey{}).(*streamState); ok {
				state.mu.Lock()
				if state.failure != nil {
					code, message = *state.failure.Error.Code, state.failure.Error.Message
				}
				state.mu.Unlock()
			}
		}
		return denyStream(ctx, code, message)
	}
	if ctx == nil {
		return nil, streamDenyError("ai_guardian_stream_unsupported", "AI Guardian requires a Bifrost stream gate")
	}
	state, _ := ctx.TrustedValue(streamStateKey{}).(*streamState)
	if state == nil {
		return denyStream(ctx, "ai_guardian_stream_unsupported", "AI Guardian requires pre-delivery streaming inspection")
	}
	state.mu.Lock()
	approved := state.approved && state.failure == nil
	state.mu.Unlock()
	if !approved {
		return denyStream(ctx, "ai_guardian_stream_error", "AI Guardian cannot approve an incomplete response")
	}
	return chunk, nil
}

func currentClient() (*daemonClient, error) {
	if activeClient != nil {
		return activeClient, nil
	}
	client, err := newDaemonClientFromEnvironment()
	if err != nil {
		return nil, err
	}
	activeClient = client
	return client, nil
}

func marshalRequest(request *schemas.BifrostRequest) (string, error) {
	if request == nil {
		return "", errUnsupported
	}
	envelope := safeContentEnvelope{}
	switch {
	case request.ChatRequest != nil:
		envelope.Provider, envelope.Model, envelope.Content = request.ChatRequest.Provider, request.ChatRequest.Model, request.ChatRequest.Input
		if params := request.ChatRequest.Params; params != nil {
			envelope.Tools = params.Tools
		}
	case request.TextCompletionRequest != nil:
		envelope.Provider, envelope.Model, envelope.Content = request.TextCompletionRequest.Provider, request.TextCompletionRequest.Model, request.TextCompletionRequest.Input
	case request.ResponsesRequest != nil:
		envelope.Provider, envelope.Model, envelope.Content = request.ResponsesRequest.Provider, request.ResponsesRequest.Model, request.ResponsesRequest.Input
		if params := request.ResponsesRequest.Params; params != nil {
			envelope.Instructions = params.Instructions
			envelope.Tools = responseContentTools(params.Tools)
		}
	case request.EmbeddingRequest != nil:
		envelope.Provider, envelope.Model, envelope.Content = request.EmbeddingRequest.Provider, request.EmbeddingRequest.Model, request.EmbeddingRequest.Input
	default:
		return "", errUnsupported
	}
	return boundedJSON(envelope)
}

// Transport authentication is excluded at its schema boundary, never by
// recursively removing similarly named application arguments or properties.
func responseContentTools(tools []schemas.ResponsesTool) []schemas.ResponsesTool {
	if tools == nil {
		return nil
	}
	content := append([]schemas.ResponsesTool{}, tools...)
	for index := range content {
		if content[index].ResponsesToolMCP != nil {
			mcp := *content[index].ResponsesToolMCP
			mcp.Authorization = nil
			mcp.Headers = nil
			content[index].ResponsesToolMCP = &mcp
		}
		if content[index].ResponsesToolNamespace != nil {
			namespace := *content[index].ResponsesToolNamespace
			namespace.Tools = responseContentTools(namespace.Tools)
			content[index].ResponsesToolNamespace = &namespace
		}
	}
	return content
}

func marshalResponse(response *schemas.BifrostResponse) (string, error) {
	if response == nil || response.ResponsesStreamResponse != nil || response.SpeechStreamResponse != nil || response.TranscriptionStreamResponse != nil {
		return "", errUnsupported
	}
	var provider schemas.ModelProvider
	var model string
	var content any
	switch {
	case response.ChatResponse != nil:
		provider, model, content = response.ChatResponse.ExtraFields.Provider, response.ChatResponse.Model, response.ChatResponse.Choices
	case response.TextCompletionResponse != nil:
		provider, model, content = response.TextCompletionResponse.ExtraFields.Provider, response.TextCompletionResponse.Model, response.TextCompletionResponse.Choices
	case response.ResponsesResponse != nil:
		provider, model, content = response.ResponsesResponse.ExtraFields.Provider, response.ResponsesResponse.Model, response.ResponsesResponse.Output
	case response.EmbeddingResponse != nil:
		provider, model, content = response.EmbeddingResponse.ExtraFields.Provider, response.EmbeddingResponse.Model, response.EmbeddingResponse.Data
	default:
		return "", errUnsupported
	}
	return boundedJSON(safeContentEnvelope{Provider: provider, Model: model, Content: content})
}

type safeContentEnvelope struct {
	Provider     schemas.ModelProvider `json:"provider,omitempty"`
	Model        string                `json:"model,omitempty"`
	Content      any                   `json:"content,omitempty"`
	Instructions *string               `json:"instructions,omitempty"`
	Tools        any                   `json:"tools,omitempty"`
}

func boundedJSON(value any) (string, error) {
	payload, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	return string(payload), nil
}

func validateVerdict(verdict daemonResponse) error {
	if verdict.Blocked {
		return nil
	}
	if !verdict.Clean && !verdict.Paused && len(verdict.Findings) == 0 {
		return errors.New("daemon returned neither clean nor blocked")
	}
	return nil
}

func denyShortCircuit(code, message string) *schemas.LLMPluginShortCircuit {
	return &schemas.LLMPluginShortCircuit{Error: denyError(code, message)}
}

func denyError(code, message string) *schemas.BifrostError {
	typeValue := "security_policy"
	codeValue := code
	status := 403
	if code == "ai_guardian_unavailable" || code == "ai_guardian_invalid_verdict" {
		status = 503
	}
	allowFallbacks := false
	return &schemas.BifrostError{
		Type:           &typeValue,
		StatusCode:     &status,
		IsBifrostError: true,
		Error:          &schemas.ErrorField{Type: &typeValue, Code: &codeValue, Message: message},
		AllowFallbacks: &allowFallbacks,
	}
}

func streamDenyError(code, message string) error {
	return &schemas.StreamInterceptionError{BifrostError: denyError(code, message)}
}

func denyStream(ctx *schemas.BifrostContext, code, message string) (*schemas.BifrostStreamChunk, error) {
	if ctx != nil {
		if state, ok := ctx.TrustedValue(streamStateKey{}).(*streamState); ok {
			state.mu.Lock()
			state.reject(ctx, code, message)
			state.mu.Unlock()
		} else if ctx.IsStreamPaused() {
			if err := ctx.ClearPausedStreamBuffer(); err != nil {
				ctx.Cancel()
			} else {
				ctx.EndStream(denyError(code, message))
			}
		}
	}
	return nil, streamDenyError(code, message)
}
