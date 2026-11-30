package main

import (
	"context"
	"encoding/json"
	"sync"

	"github.com/maximhq/bifrost/core/schemas"
)

type streamStateKey struct{}

type streamState struct {
	mu       sync.Mutex
	ready    bool
	approved bool
	retained int
	replay   int64
	failure  *schemas.BifrostError
	stop     func() bool
}

var streamStateInit sync.Mutex

func isStreamingResponse(ctx *schemas.BifrostContext, response *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) bool {
	var requestType schemas.RequestType
	if response != nil {
		if fields := response.GetExtraFields(); fields != nil {
			requestType = fields.RequestType
		}
		if response.ResponsesStreamResponse != nil || response.SpeechStreamResponse != nil || response.TranscriptionStreamResponse != nil || response.ImageGenerationStreamResponse != nil {
			return true
		}
		if response.ChatResponse != nil {
			for _, choice := range response.ChatResponse.Choices {
				if choice.ChatStreamResponseChoice != nil {
					return true
				}
			}
		}
	} else if bifrostErr != nil {
		requestType = bifrostErr.ExtraFields.RequestType
	}
	switch requestType {
	case schemas.ChatCompletionStreamRequest, schemas.TextCompletionStreamRequest, schemas.ResponsesStreamRequest, schemas.ResponsesRetrieveStreamRequest, schemas.SpeechStreamRequest, schemas.TranscriptionStreamRequest, schemas.ImageGenerationStreamRequest, schemas.ImageEditStreamRequest, schemas.PassthroughStreamRequest:
		return true
	}
	return ctx != nil && ctx.Value(schemas.BifrostContextKeyStreamStartTime) != nil && requestType != schemas.RealtimeRequest
}

func requestStreamState(ctx *schemas.BifrostContext) *streamState {
	if state, ok := ctx.TrustedValue(streamStateKey{}).(*streamState); ok {
		return state
	}
	streamStateInit.Lock()
	defer streamStateInit.Unlock()
	if state, ok := ctx.TrustedValue(streamStateKey{}).(*streamState); ok {
		return state
	}
	state := &streamState{}
	ctx.SetTrustedValue(streamStateKey{}, state)
	return state
}

func inspectStream(ctx *schemas.BifrostContext, response *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) (*schemas.BifrostResponse, *schemas.BifrostError, error) {
	if ctx == nil {
		return nil, denyError("ai_guardian_stream_unsupported", "AI Guardian requires a Bifrost stream gate"), nil
	}
	ctx = ctx.Root()
	state := requestStreamState(ctx)
	state.mu.Lock()
	defer state.mu.Unlock()
	fail := func(code, message string) (*schemas.BifrostResponse, *schemas.BifrostError, error) {
		state.failure = denyError(code, message)
		state.approved = false
		state.finish()
		if ctx.IsStreamPaused() {
			if err := ctx.ClearPausedStreamBuffer(); err != nil {
				ctx.Cancel()
			} else {
				// The following GateSend ends the stream with this error. Ending
				// here would lose an error before the first delivery target exists.
				ctx.ResumeStream()
			}
		}
		return nil, state.failure, nil
	}
	if ctx.Err() != nil {
		return fail("ai_guardian_stream_cancelled", "AI Guardian streaming inspection cancelled")
	}
	if state.failure != nil {
		return nil, state.failure, nil
	}
	if bifrostErr != nil {
		return fail("ai_guardian_stream_error", "AI Guardian cannot approve an incomplete response")
	}
	if state.approved {
		return fail("ai_guardian_stream_error", "AI Guardian received content after stream completion")
	}
	if !state.ready {
		ctx.PauseStream()
		if !ctx.IsStreamPaused() {
			return fail("ai_guardian_stream_unsupported", "AI Guardian requires an active Bifrost stream gate")
		}
		if err := ctx.ClearPausedStreamBuffer(); err != nil {
			ctx.Cancel()
			return fail("ai_guardian_stream_unsupported", "AI Guardian requires a clearable Bifrost stream gate")
		}
		state.ready = true
		state.stop = context.AfterFunc(ctx, func() {
			state.mu.Lock()
			defer state.mu.Unlock()
			state.reject(ctx, "ai_guardian_stream_cancelled", "AI Guardian streaming inspection cancelled")
		})
	}
	client, err := currentClient()
	if err != nil {
		return fail("ai_guardian_unavailable", "AI Guardian daemon unavailable")
	}
	if response == nil || (response.ChatResponse == nil && response.TextCompletionResponse == nil && response.ResponsesStreamResponse == nil) {
		return fail("ai_guardian_response_error", "AI Guardian received an unsupported stream response")
	}
	if event := response.ResponsesStreamResponse; event != nil {
		switch event.Type {
		case schemas.ResponsesStreamResponseTypeError, schemas.ResponsesStreamResponseTypeFailed, schemas.ResponsesStreamResponseTypeIncomplete:
			return fail("ai_guardian_stream_error", "AI Guardian cannot approve an incomplete response")
		}
		if event.Error != nil {
			return fail("ai_guardian_stream_error", "AI Guardian cannot approve an incomplete response")
		}
	}
	var choices []schemas.BifrostResponseChoice
	if response.ChatResponse != nil {
		choices = response.ChatResponse.Choices
	} else if response.TextCompletionResponse != nil {
		choices = response.TextCompletionResponse.Choices
	}
	// The pinned host accumulator assembles only the first choice.
	if len(choices) > 1 || (len(choices) == 1 && choices[0].Index != 0) {
		return fail("ai_guardian_stream_unsupported", "AI Guardian requires a single-choice stream")
	}
	// Bound application content separately from repeated wire metadata. The
	// replay budget also charges empty chunks and stays below the host gate cap.
	payload, err := json.Marshal(response)
	if err != nil {
		return fail("ai_guardian_response_error", "AI Guardian could not inspect the stream response")
	}
	contentBytes, err := streamContentBytes(response)
	if err != nil {
		return fail("ai_guardian_response_error", "AI Guardian could not inspect the stream response")
	}
	replayLimit := int64(32 * 1024 * 1024)
	if client.maxPayload < int(replayLimit/64) {
		replayLimit = int64(client.maxPayload) * 64
	}
	if contentBytes > client.maxPayload-state.retained || int64(len(payload))+512 > replayLimit-state.replay {
		return fail("ai_guardian_stream_too_large", "AI Guardian streaming response exceeds configured limit")
	}
	state.retained += contentBytes
	state.replay += int64(len(payload)) + 512
	final, _ := ctx.Value(schemas.BifrostContextKeyStreamEndIndicator).(bool)
	tracer := ctx.Value(schemas.BifrostContextKeyTracer).(schemas.Tracer)
	traceID, _ := ctx.Value(schemas.BifrostContextKeyTraceID).(string)
	// AddStreamingChunk tracks timing only in the pinned host. Accumulate here
	// so inspection never depends on another plugin being installed or ordered.
	tracer.ProcessStreamingChunk(ctx, traceID, final, response, nil)
	if !final {
		return response, nil, nil
	}
	content, err := marshalResponse(ctx.GetAccumulatedResponse())
	if err != nil {
		return fail("ai_guardian_response_error", "AI Guardian could not assemble the complete response")
	}
	if len(content) > client.maxPayload {
		return fail("ai_guardian_stream_too_large", "AI Guardian streaming response exceeds configured limit")
	}
	verdict, err := client.check(content)
	if ctx.Err() != nil {
		return fail("ai_guardian_stream_cancelled", "AI Guardian streaming inspection cancelled")
	}
	if err != nil {
		if client.failClosed {
			return fail("ai_guardian_unavailable", "AI Guardian daemon unavailable")
		}
	} else if err := validateVerdict(verdict); err != nil {
		if client.failClosed {
			return fail("ai_guardian_invalid_verdict", "AI Guardian received an invalid daemon verdict")
		}
	} else if verdict.blocks() || verdict.requiresRedaction() {
		return fail("ai_guardian_denied", "AI Guardian denied the response")
	}
	state.approved = true
	state.finish()
	ctx.ResumeStream()
	return response, nil, nil
}

func (state *streamState) finish() {
	state.retained = 0
	state.replay = 0
	if state.stop != nil {
		state.stop()
		state.stop = nil
	}
}

// Count application string values without charging repeated JSON field names,
// model identity, or transport metadata for every token. Full encoded size is
// checked once after assembly; replay accounting bounds all remaining objects.
func streamContentBytes(response *schemas.BifrostResponse) (int, error) {
	var content any
	switch {
	case response.ChatResponse != nil:
		content = response.ChatResponse.Choices
	case response.TextCompletionResponse != nil:
		content = response.TextCompletionResponse.Choices
	case response.ResponsesStreamResponse != nil:
		event := response.ResponsesStreamResponse
		switch event.Type {
		case schemas.ResponsesStreamResponseTypeOutputTextDelta,
			schemas.ResponsesStreamResponseTypeFunctionCallArgumentsDelta,
			schemas.ResponsesStreamResponseTypeMCPCallArgumentsDelta,
			schemas.ResponsesStreamResponseTypeCodeInterpreterCallCodeDelta,
			schemas.ResponsesStreamResponseTypeCustomToolCallInputDelta,
			schemas.ResponsesStreamResponseTypeShellCallCommandDelta,
			schemas.ResponsesStreamResponseTypeApplyPatchCallOperationDiffDelta:
			content = event.Delta
		case schemas.ResponsesStreamResponseTypeRefusalDelta:
			content = event.Refusal
			if event.Refusal == nil {
				content = event.Delta
			}
		case schemas.ResponsesStreamResponseTypeReasoningSummaryTextDelta, schemas.ResponsesStreamResponseTypeReasoningTextDelta:
			content = []*string{event.Delta, event.Signature}
		case schemas.ResponsesStreamResponseTypeShellCallOutputContentDelta:
			content = event.ShellOutputDelta
		default:
			// Full snapshots repeat prior deltas. Replay and final encoded-size
			// checks bound them without charging the same content again.
			return 0, nil
		}
	}
	payload, err := json.Marshal(content)
	if err != nil {
		return 0, err
	}
	var value any
	if err := json.Unmarshal(payload, &value); err != nil {
		return 0, err
	}
	var count func(any) int
	count = func(value any) int {
		switch value := value.(type) {
		case string:
			return len(value)
		case []any:
			total := 0
			for _, item := range value {
				total += count(item)
			}
			return total
		case map[string]any:
			total := 0
			for _, item := range value {
				total += count(item)
			}
			return total
		}
		return 0
	}
	return count(value), nil
}

// Called with the state lock held. EndStream flushes, so revoke approval and
// clear paused replay first; a gateway that cannot clear must be cancelled.
func (state *streamState) reject(ctx *schemas.BifrostContext, code, message string) {
	state.approved = false
	state.failure = denyError(code, message)
	state.finish()
	if ctx.IsStreamPaused() {
		if err := ctx.ClearPausedStreamBuffer(); err != nil {
			ctx.Cancel()
			return
		}
	}
	ctx.EndStream(state.failure)
}
