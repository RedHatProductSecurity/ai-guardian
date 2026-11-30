package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	bifrost "github.com/maximhq/bifrost/core"
	providerutils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/framework/tracing"
)

// Exercise the pinned host's real accumulator and provider send/close helpers,
// not a mock which lets the transport callback pause before the send gate.
type streamHost struct {
	ctx    *schemas.BifrostContext
	tracer *streamTestTracer
	chunks chan *schemas.BifrostStreamChunk
	index  int
}

type streamTestTracer struct {
	*tracing.Tracer
	snapshots atomic.Int32
	ended     chan struct{}
	endOnce   sync.Once
}

func (tracer *streamTestTracer) GetAccumulatedResponse(traceID string) *schemas.BifrostResponse {
	tracer.snapshots.Add(1)
	return tracer.Tracer.GetAccumulatedResponse(traceID)
}

func (tracer *streamTestTracer) EndStream(traceID string, err *schemas.BifrostError) {
	tracer.Tracer.EndStream(traceID, err)
	tracer.endOnce.Do(func() { close(tracer.ended) })
}

func newStreamHost(t *testing.T) *streamHost {
	t.Helper()
	logger := bifrost.NewDefaultLogger(schemas.LogLevelError)
	store := tracing.NewTraceStore(time.Minute, logger)
	tracer := &streamTestTracer{Tracer: tracing.NewTracer(store, nil, logger), ended: make(chan struct{})}
	ctx := schemas.NewBifrostContext(context.Background(), time.Time{})
	ctx.SetValue(schemas.BifrostContextKeyTracer, tracer)
	ctx.SetValue(schemas.BifrostContextKeyTraceID, tracer.CreateTrace(""))
	ctx.SetValue(schemas.BifrostContextKeyStreamStartTime, time.Now())
	t.Cleanup(func() {
		ctx.Cancel()
		tracer.Stop()
	})
	return &streamHost{ctx: ctx, tracer: tracer, chunks: make(chan *schemas.BifrostStreamChunk, 2048)}
}

func streamPostRunner(ctx *schemas.BifrostContext, response *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) (*schemas.BifrostResponse, *schemas.BifrostError) {
	result, failure, _ := PostLLMHook(ctx, response, bifrostErr)
	return result, failure
}

func chatDelta(index int, text string) *schemas.BifrostResponse {
	return &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{
		Model:  "stream-model",
		Object: "chat.completion.chunk",
		Choices: []schemas.BifrostResponseChoice{{
			Index: 0,
			ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{
				Delta: &schemas.ChatStreamResponseChoiceDelta{Content: &text},
			},
		}},
		ExtraFields: schemas.BifrostResponseExtraFields{RequestType: schemas.ChatCompletionStreamRequest, ChunkIndex: index},
	}}
}

func (host *streamHost) send(text string, final bool) {
	host.ctx.SetValue(schemas.BifrostContextKeyStreamEndIndicator, final)
	providerutils.ProcessAndSendResponse(host.ctx, streamPostRunner, chatDelta(host.index, text), host.chunks, nil)
	host.index++
}

func (host *streamHost) close() { providerutils.CloseStream(host.ctx, host.chunks) }

func assertStreamHeld(t *testing.T, host *streamHost) {
	t.Helper()
	if !host.ctx.IsStreamPaused() {
		t.Fatal("provider gate was not paused before send")
	}
	select {
	case chunk := <-host.chunks:
		t.Fatalf("unapproved chunk escaped the pinned send gate: %#v", chunk)
	default:
	}
	if got := host.tracer.snapshots.Load(); got != 0 {
		t.Fatalf("rebuilt assembled response before final chunk: %d", got)
	}
}

func streamDaemon(t *testing.T, verdict string) *atomic.Int32 {
	t.Helper()
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		calls.Add(1)
		_, _ = writer.Write([]byte(verdict))
	}))
	t.Cleanup(server.Close)
	activeClient = &daemonClient{url: server.URL, maxPayload: 1024 * 1024, failClosed: true, httpClient: server.Client()}
	t.Cleanup(func() { activeClient = nil })
	return &calls
}

func TestStreamPinnedHostApprovesCompleteResponseOnce(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		calls.Add(1)
		var body daemonRequest
		if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		if !strings.Contains(body.Content, "complete response") || strings.Contains(body.Content, `"delta"`) {
			t.Errorf("daemon did not receive assembled content: %s", body.Content)
		}
		_, _ = writer.Write([]byte(`{"clean":true}`))
	}))
	defer server.Close()
	activeClient = &daemonClient{url: server.URL, maxPayload: 4096, failClosed: true, httpClient: server.Client()}
	defer func() { activeClient = nil }()
	host := newStreamHost(t)
	host.send("complete ", false)
	assertStreamHeld(t, host)
	host.send("response", false)
	assertStreamHeld(t, host)
	if calls.Load() != 0 {
		t.Fatal("daemon called for a partial response")
	}
	host.send("", true)
	host.close()
	var content strings.Builder
	var count int
	for chunk := range host.chunks {
		result, err := HTTPTransportStreamChunkHook(host.ctx, nil, chunk)
		if err != nil || result == nil {
			t.Fatalf("approved replay denied: %v", err)
		}
		if _, err := json.Marshal(result); err != nil {
			t.Fatal(err)
		}
		content.WriteString(*result.BifrostChatResponse.Choices[0].ChatStreamResponseChoice.Delta.Content)
		count++
	}
	if content.String() != "complete response" || count != 3 || calls.Load() != 1 || host.tracer.snapshots.Load() != 1 {
		t.Fatalf("replay=%q chunks=%d checks=%d snapshots=%d", content.String(), count, calls.Load(), host.tracer.snapshots.Load())
	}
	state := requestStreamState(host.ctx)
	if state.stop != nil || state.retained != 0 {
		t.Fatal("completed stream retained cancellation callback or accounting")
	}
}

func TestStreamPinnedHostDeniesFindingAcrossChunks(t *testing.T) {
	for _, failClosed := range []bool{false, true} {
		t.Run(fmt.Sprintf("failClosed=%t", failClosed), func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				calls.Add(1)
				var body daemonRequest
				if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
					t.Error(err)
				}
				if !strings.Contains(body.Content, "synthetic-denied-content") {
					t.Error("split finding was not reassembled")
				}
				_, _ = writer.Write([]byte(`{"clean":false,"blocked":true}`))
			}))
			defer server.Close()
			activeClient = &daemonClient{url: server.URL, maxPayload: 4096, failClosed: failClosed, httpClient: server.Client()}
			defer func() { activeClient = nil }()
			host := newStreamHost(t)
			host.send("synthetic-denied-", false)
			assertStreamHeld(t, host)
			host.send("content", true)
			host.close()
			count := 0
			for chunk := range host.chunks {
				payload, err := json.Marshal(chunk)
				if err != nil || strings.Contains(string(payload), "synthetic-denied-") || chunk.BifrostChatResponse != nil {
					t.Fatalf("denial retained client-visible response content: %s / %v", payload, err)
				}
				result, err := HTTPTransportStreamChunkHook(host.ctx, nil, chunk)
				if result != nil {
					t.Fatal("transport forwarded a denied chunk")
				}
				assertStreamError(t, err, "ai_guardian_denied")
				count++
			}
			if count != 1 || calls.Load() != 1 {
				t.Fatalf("terminal chunks=%d checks=%d", count, calls.Load())
			}
		})
	}
}

func TestStreamPinnedHostNoDaemonRoundTripPerDelta(t *testing.T) {
	calls := streamDaemon(t, `{"clean":true}`)
	activeClient.maxPayload = defaultMaxPayloadBytes
	host := newStreamHost(t)
	for range 1000 {
		host.send("x", false)
	}
	assertStreamHeld(t, host)
	if calls.Load() != 0 {
		t.Fatalf("daemon calls for partial deltas = %d", calls.Load())
	}
	host.send("", true)
	host.close()
	count := 0
	for range host.chunks {
		count++
	}
	if calls.Load() != 1 || host.tracer.snapshots.Load() != 1 || count != 1001 {
		t.Fatalf("checks=%d snapshots=%d replay=%d", calls.Load(), host.tracer.snapshots.Load(), count)
	}
}

func TestStreamPinnedHostProviderErrorDropsHeldContent(t *testing.T) {
	calls := streamDaemon(t, `{"clean":true}`)
	host := newStreamHost(t)
	host.send("unapproved original", false)
	assertStreamHeld(t, host)
	providerutils.ProcessAndSendBifrostError(host.ctx, streamPostRunner, &schemas.BifrostError{
		IsBifrostError: true, Error: &schemas.ErrorField{Message: "upstream failed"},
	}, host.chunks, bifrost.NewDefaultLogger(schemas.LogLevelError), nil)
	host.close()
	for chunk := range host.chunks {
		payload, _ := json.Marshal(chunk)
		if chunk.BifrostError == nil || strings.Contains(string(payload), "unapproved original") {
			t.Fatalf("provider error flushed original content: %s", payload)
		}
		result, err := HTTPTransportStreamChunkHook(host.ctx, nil, chunk)
		if result != nil {
			t.Fatal("error response retained content")
		}
		assertStreamError(t, err, "ai_guardian_stream_error")
	}
	if calls.Load() != 0 {
		t.Fatal("incomplete response was submitted for approval")
	}
}

func TestStreamPinnedHostCloseWithoutFinalCannotExposeForcedDrain(t *testing.T) {
	calls := streamDaemon(t, `{"clean":true}`)
	host := newStreamHost(t)
	host.send("incomplete original", false)
	assertStreamHeld(t, host)
	host.close()
	count := 0
	for chunk := range host.chunks {
		// CloseStream force-ends the upstream gate, which flushes this original.
		// The transport must refuse it rather than treating EOS as approval.
		result, err := HTTPTransportStreamChunkHook(host.ctx, nil, chunk)
		if result != nil {
			t.Fatal("forced drain exposed an incomplete response")
		}
		assertStreamError(t, err, "ai_guardian_stream_error")
		count++
	}
	if count != 1 || calls.Load() != 0 {
		t.Fatalf("forced-drain chunks=%d checks=%d", count, calls.Load())
	}
}

func TestStreamPinnedHostBoundIncludesCumulativeAndEmptyChunks(t *testing.T) {
	for _, text := range []string{strings.Repeat("x", 4096), ""} {
		t.Run(fmt.Sprintf("empty=%t", text == ""), func(t *testing.T) {
			calls := streamDaemon(t, `{"clean":true}`)
			activeClient.maxPayload = 8191
			activeClient.failClosed = false
			host := newStreamHost(t)
			host.send(text, false)
			assertStreamHeld(t, host)
			for range 300 {
				host.send(text, false)
				if requestStreamState(host.ctx).failure != nil {
					break
				}
			}
			host.close()
			count := 0
			for chunk := range host.chunks {
				if chunk.BifrostError == nil || chunk.BifrostChatResponse != nil {
					t.Fatal("oversized response retained original content")
				}
				result, err := HTTPTransportStreamChunkHook(host.ctx, nil, chunk)
				if result != nil {
					t.Fatal("oversized response emitted data")
				}
				assertStreamError(t, err, "ai_guardian_stream_too_large")
				count++
			}
			if count != 1 || calls.Load() != 0 {
				t.Fatalf("oversize chunks=%d checks=%d", count, calls.Load())
			}
		})
	}
}

func TestStreamPinnedHostCancellationCleansUpWithoutAnotherChunk(t *testing.T) {
	calls := streamDaemon(t, `{"clean":true}`)
	host := newStreamHost(t)
	host.send("cancelled original", false)
	assertStreamHeld(t, host)
	host.ctx.Cancel()
	select {
	case <-host.tracer.ended:
	case <-time.After(time.Second):
		t.Fatal("request cancellation did not terminate paused gate")
	}
	host.close()
	for chunk := range host.chunks {
		result, _ := HTTPTransportStreamChunkHook(host.ctx, nil, chunk)
		if result != nil {
			t.Fatal("cancelled request emitted content")
		}
	}
	state := requestStreamState(host.ctx)
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.approved || state.failure == nil || state.retained != 0 || state.stop != nil || calls.Load() != 0 {
		t.Fatal("cancellation retained approval, response accounting, or callback")
	}
}

func TestStreamPinnedHostDaemonErrorPolicyAtFinal(t *testing.T) {
	for _, body := range []string{"invalid-json", `{}`, `{"clean":false,"findings":[{"action_taken":"warn"}]}`} {
		for _, failClosed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/closed=%t", body, failClosed), func(t *testing.T) {
				calls := streamDaemon(t, body)
				activeClient.failClosed = failClosed
				host := newStreamHost(t)
				host.send("policy-controlled output", false)
				assertStreamHeld(t, host)
				host.send("", true)
				host.close()
				wantAllowed := !failClosed || strings.Contains(body, "warn")
				allowed := 0
				for chunk := range host.chunks {
					result, err := HTTPTransportStreamChunkHook(host.ctx, nil, chunk)
					if wantAllowed {
						if err != nil || result == nil {
							t.Fatalf("configured allow denied: %v", err)
						}
						allowed++
					} else if result != nil || err == nil {
						t.Fatal("configured block emitted content")
					}
				}
				if calls.Load() != 1 || (wantAllowed && allowed != 2) {
					t.Fatalf("checks=%d allowed=%d", calls.Load(), allowed)
				}
			})
		}
	}
}

func TestPostLLMHookNeverRetainsResponseOnDenial(t *testing.T) {
	streamDaemon(t, `{"clean":false,"blocked":true}`)
	response := &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{Model: "test-model"}}
	result, failure, err := PostLLMHook(nil, response, nil)
	if result != nil || failure == nil || err != nil {
		t.Fatalf("denied response = %v, error = %v / %v", result, failure, err)
	}
	chunk := providerutils.BuildClientStreamChunk(context.Background(), result, failure)
	payload, err := json.Marshal(chunk)
	if err != nil || chunk.BifrostChatResponse != nil || strings.Contains(string(payload), "test-model") {
		t.Fatalf("denied output won serialization over security error: %s / %v", payload, err)
	}
}

func TestStreamMissingGateFailsClosedBeforeAnyContent(t *testing.T) {
	calls := streamDaemon(t, `{"clean":true}`)
	activeClient.failClosed = false
	for _, noOp := range []bool{false, true} {
		t.Run(fmt.Sprintf("noop=%t", noOp), func(t *testing.T) {
			ctx := schemas.NewBifrostContext(context.Background(), time.Time{})
			defer ctx.Cancel()
			ctx.SetValue(schemas.BifrostContextKeyStreamStartTime, time.Now())
			ctx.SetValue(schemas.BifrostContextKeyTraceID, "unsupported")
			if noOp {
				ctx.SetValue(schemas.BifrostContextKeyTracer, &schemas.NoOpTracer{})
			}
			result, failure, err := PostLLMHook(ctx, chatDelta(0, "unapproved"), nil)
			if result != nil || failure == nil || err != nil || failure.AllowFallbacks == nil || *failure.AllowFallbacks {
				t.Fatalf("missing gate not terminal: %v / %v / %v", result, failure, err)
			}
		})
	}
	if calls.Load() != 0 {
		t.Fatal("unsupported stream reached daemon")
	}
}

func TestStreamTransportRejectsMixedContentAndError(t *testing.T) {
	host := newStreamHost(t)
	chunk := &schemas.BifrostStreamChunk{
		BifrostChatResponse: chatDelta(0, "unapproved original").ChatResponse,
		BifrostError:        denyError("ai_guardian_denied", "AI Guardian denied the response"),
	}
	result, err := HTTPTransportStreamChunkHook(host.ctx, nil, chunk)
	if result != nil {
		t.Fatal("mixed content/error was passed to response-first serializer")
	}
	assertStreamError(t, err, "ai_guardian_stream_error")
}

func TestStreamPinnedHostAccumulationCoexistsWithLoggingPlugin(t *testing.T) {
	for _, order := range []string{"none", "before", "after"} {
		t.Run(order, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				calls.Add(1)
				var body daemonRequest
				if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
					t.Error(err)
				}
				if !strings.Contains(body.Content, `"content":"joined finding"`) {
					t.Errorf("logging order changed inspected content: %s", body.Content)
				}
				_, _ = writer.Write([]byte(`{"clean":false,"blocked":true}`))
			}))
			defer server.Close()
			activeClient = &daemonClient{url: server.URL, maxPayload: 4096, failClosed: true, httpClient: server.Client()}
			defer func() { activeClient = nil }()
			host := newStreamHost(t)
			runner := func(ctx *schemas.BifrostContext, response *schemas.BifrostResponse, failure *schemas.BifrostError) (*schemas.BifrostResponse, *schemas.BifrostError) {
				traceID, _ := ctx.Value(schemas.BifrostContextKeyTraceID).(string)
				final, _ := ctx.Value(schemas.BifrostContextKeyStreamEndIndicator).(bool)
				if order == "before" {
					host.tracer.ProcessStreamingChunk(ctx, traceID, final, response, failure)
				}
				result, denial := streamPostRunner(ctx, response, failure)
				if order == "after" {
					host.tracer.ProcessStreamingChunk(ctx, traceID, final, response, failure)
				}
				return result, denial
			}
			for index, part := range []string{"joined ", "finding"} {
				host.ctx.SetValue(schemas.BifrostContextKeyStreamEndIndicator, index == 1)
				providerutils.ProcessAndSendResponse(host.ctx, runner, chatDelta(index, part), host.chunks, nil)
			}
			host.close()
			for chunk := range host.chunks {
				if chunk.BifrostChatResponse != nil || chunk.BifrostError == nil {
					t.Fatal("logging order exposed denied replay")
				}
			}
			if calls.Load() != 1 {
				t.Fatalf("checks=%d, want 1", calls.Load())
			}
		})
	}
}

func TestStreamPinnedHostCancellationDuringFinalCheckNeverApproves(t *testing.T) {
	checking := make(chan struct{})
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		close(checking)
		<-release
		_, _ = writer.Write([]byte(`{"clean":true}`))
	}))
	defer server.Close()
	activeClient = &daemonClient{url: server.URL, maxPayload: 4096, failClosed: true, httpClient: server.Client()}
	defer func() { activeClient = nil }()
	host := newStreamHost(t)
	host.send("must not escape cancellation", false)
	done := make(chan struct{})
	go func() {
		host.send("", true)
		host.close()
		close(done)
	}()
	select {
	case <-checking:
	case <-time.After(time.Second):
		close(release)
		t.Fatal("final check did not start")
	}
	host.ctx.Cancel()
	close(release)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("final hook did not complete after cancellation")
	}
	for chunk := range host.chunks {
		result, _ := HTTPTransportStreamChunkHook(host.ctx, nil, chunk)
		if result != nil {
			t.Fatal("clean verdict overrode request cancellation")
		}
	}
	state := requestStreamState(host.ctx)
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.approved || state.failure == nil || state.stop != nil || state.retained != 0 || state.replay != 0 {
		t.Fatal("cancelled final check retained approval or resources")
	}
}

func TestStreamPinnedHostStateIsolatedAcrossConcurrentRequests(t *testing.T) {
	calls := streamDaemon(t, `{"clean":true}`)
	const count = 8
	hosts := make([]*streamHost, count)
	for index := range hosts {
		hosts[index] = newStreamHost(t)
	}
	var group sync.WaitGroup
	for index, host := range hosts {
		group.Add(1)
		go func() {
			defer group.Done()
			host.send(fmt.Sprintf("request-%d", index), false)
			host.send(" done", true)
			host.close()
		}()
	}
	group.Wait()
	for index, host := range hosts {
		var content strings.Builder
		for chunk := range host.chunks {
			result, err := HTTPTransportStreamChunkHook(host.ctx, nil, chunk)
			if result == nil || err != nil {
				t.Fatalf("request %d lost approval: %v", index, err)
			}
			content.WriteString(*result.BifrostChatResponse.Choices[0].ChatStreamResponseChoice.Delta.Content)
		}
		if want := fmt.Sprintf("request-%d done", index); content.String() != want {
			t.Fatalf("request %d replay=%q, want %q", index, content.String(), want)
		}
	}
	if calls.Load() != count {
		t.Fatalf("checks=%d, want %d", calls.Load(), count)
	}
}

func TestStreamPinnedHostUnsupportedChoiceNeverReachesDaemon(t *testing.T) {
	calls := streamDaemon(t, `{"clean":true}`)
	activeClient.failClosed = false
	for _, multiple := range []bool{false, true} {
		host := newStreamHost(t)
		response := chatDelta(0, "uninspected choice")
		if multiple {
			response.ChatResponse.Choices = append(response.ChatResponse.Choices, response.ChatResponse.Choices[0])
		} else {
			response.ChatResponse.Choices[0].Index = 1
		}
		providerutils.ProcessAndSendResponse(host.ctx, streamPostRunner, response, host.chunks, nil)
		host.close()
		for chunk := range host.chunks {
			if chunk.BifrostChatResponse != nil || chunk.BifrostError == nil {
				t.Fatal("unsupported choice was allowed")
			}
		}
	}
	if calls.Load() != 0 {
		t.Fatal("unsupported stream shape reached daemon")
	}
}

func TestStreamPinnedHostTextAndResponsesAssembly(t *testing.T) {
	for _, kind := range []string{"text", "responses"} {
		t.Run(kind, func(t *testing.T) {
			var checks atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				checks.Add(1)
				var body daemonRequest
				if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
					t.Error(err)
				}
				if !strings.Contains(body.Content, "joined finding") {
					t.Errorf("%s did not assemble fragments: %s", kind, body.Content)
				}
				_, _ = writer.Write([]byte(`{"clean":false,"blocked":true}`))
			}))
			defer server.Close()
			activeClient = &daemonClient{url: server.URL, maxPayload: 4096, failClosed: true, httpClient: server.Client()}
			defer func() { activeClient = nil }()
			host := newStreamHost(t)
			for index, part := range []string{"joined ", "finding"} {
				fields := schemas.BifrostResponseExtraFields{ChunkIndex: index}
				var response *schemas.BifrostResponse
				if kind == "text" {
					fields.RequestType = schemas.TextCompletionStreamRequest
					response = &schemas.BifrostResponse{TextCompletionResponse: &schemas.BifrostTextCompletionResponse{
						Model: "model", ExtraFields: fields,
						Choices: []schemas.BifrostResponseChoice{{TextCompletionResponseChoice: &schemas.TextCompletionResponseChoice{Text: &part}}},
					}}
				} else {
					fields.RequestType = schemas.ResponsesStreamRequest
					response = &schemas.BifrostResponse{ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
						Type: schemas.ResponsesStreamResponseTypeOutputTextDelta, SequenceNumber: index,
						ContentIndex: bifrost.Ptr(0), Delta: &part, ExtraFields: fields,
					}}
				}
				host.ctx.SetValue(schemas.BifrostContextKeyStreamEndIndicator, index == 1)
				providerutils.ProcessAndSendResponse(host.ctx, streamPostRunner, response, host.chunks, nil)
				if index == 0 {
					assertStreamHeld(t, host)
				}
			}
			host.close()
			for chunk := range host.chunks {
				if chunk.BifrostChatResponse != nil || chunk.BifrostTextCompletionResponse != nil || chunk.BifrostResponsesStreamResponse != nil || chunk.BifrostError == nil {
					t.Fatal("denied assembled content remained in serializable chunk")
				}
			}
			if checks.Load() != 1 {
				t.Fatalf("checks=%d, want 1", checks.Load())
			}
		})
	}
}

func TestStreamPinnedHostResponsesFailureCannotApproveEarlierContent(t *testing.T) {
	for _, kind := range []schemas.ResponsesStreamResponseType{
		schemas.ResponsesStreamResponseTypeError,
		schemas.ResponsesStreamResponseTypeFailed,
		schemas.ResponsesStreamResponseTypeIncomplete,
	} {
		t.Run(string(kind), func(t *testing.T) {
			calls := streamDaemon(t, `{"clean":true}`)
			host := newStreamHost(t)
			for index, event := range []*schemas.BifrostResponsesStreamResponse{
				{Type: schemas.ResponsesStreamResponseTypeOutputTextDelta, Delta: stringPtr("unapproved original"), ContentIndex: bifrost.Ptr(0)},
				{Type: kind, Message: stringPtr("provider error text")},
			} {
				event.ExtraFields = schemas.BifrostResponseExtraFields{RequestType: schemas.ResponsesStreamRequest, ChunkIndex: index}
				host.ctx.SetValue(schemas.BifrostContextKeyStreamEndIndicator, index == 1)
				providerutils.ProcessAndSendResponse(host.ctx, streamPostRunner, &schemas.BifrostResponse{ResponsesStreamResponse: event}, host.chunks, nil)
			}
			host.close()
			for chunk := range host.chunks {
				if chunk.BifrostResponsesStreamResponse != nil || chunk.BifrostError == nil {
					t.Fatal("provider failed event released held content")
				}
			}
			if calls.Load() != 0 {
				t.Fatal("provider failed event was considered approvable")
			}
		})
	}
}

func (host *streamHost) sendResponses(event *schemas.BifrostResponsesStreamResponse, final bool) {
	event.SequenceNumber = host.index
	event.ExtraFields.RequestType = schemas.ResponsesStreamRequest
	event.ExtraFields.ChunkIndex = host.index
	host.ctx.SetValue(schemas.BifrostContextKeyStreamEndIndicator, final)
	providerutils.ProcessAndSendResponse(host.ctx, streamPostRunner, &schemas.BifrostResponse{ResponsesStreamResponse: event}, host.chunks, nil)
	host.index++
}

func TestResponsesStreamContentBytesCountsTypedIncrementalFields(t *testing.T) {
	for _, test := range []struct {
		name  string
		event schemas.BifrostResponsesStreamResponse
		want  int
	}{
		{"arguments", schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeFunctionCallArgumentsDelta, Delta: stringPtr("args")}, 4},
		{"reasoning", schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeReasoningSummaryTextDelta, Delta: stringPtr("why"), Signature: stringPtr("\u03bb")}, 5},
		{"refusal", schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeRefusalDelta, Refusal: stringPtr("refused")}, 7},
		{"refusal-delta", schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeRefusalDelta, Delta: stringPtr("refused")}, 7},
		{"shell-output", schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeShellCallOutputContentDelta, ShellOutputDelta: &schemas.ResponsesShellCallOutputDelta{Stdout: stringPtr("out"), Stderr: stringPtr("error")}}, 8},
		{"shell-empty", schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeShellCallOutputContentDelta}, 0},
		{"snapshot", schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeOutputTextDone, Text: stringPtr("already counted")}, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			test.event.ItemID = stringPtr(strings.Repeat("metadata", 100))
			test.event.ExtraFields.ProviderResponseHeaders = map[string]string{"x-request-id": "transport-only"}
			got, err := streamContentBytes(&schemas.BifrostResponse{ResponsesStreamResponse: &test.event})
			if err != nil || got != test.want {
				t.Fatalf("incremental bytes=%d, want %d, err=%v", got, test.want, err)
			}
		})
	}
}

func TestStreamPinnedHostResponsesContentBudgetIgnoresMetadataAndSnapshots(t *testing.T) {
	for _, deltaBytes := range []int{1, 64} {
		t.Run(fmt.Sprintf("deltaBytes=%d", deltaBytes), func(t *testing.T) {
			const deltaCount = 3000
			delta := strings.Repeat("x", deltaBytes)
			want := strings.Repeat(delta, deltaCount)
			itemID := "msg_" + strings.Repeat("i", 160)
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				calls.Add(1)
				var body daemonRequest
				if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
					t.Error(err)
					return
				}
				var envelope struct {
					Content []schemas.ResponsesMessage `json:"content"`
				}
				if err := json.Unmarshal([]byte(body.Content), &envelope); err != nil {
					t.Error(err)
					return
				}
				if len(envelope.Content) != 1 || envelope.Content[0].Content == nil || len(envelope.Content[0].Content.ContentBlocks) != 1 {
					t.Errorf("assembled output does not contain exactly one text block")
				} else if text := envelope.Content[0].Content.ContentBlocks[0].Text; text == nil || *text != want {
					t.Error("assembled output differs from the delivered deltas")
				}
				if strings.Contains(body.Content, "transport-metadata-only") {
					t.Error("transport metadata entered the scan envelope")
				}
				_, _ = writer.Write([]byte(`{"clean":true}`))
			}))
			defer server.Close()
			activeClient = &daemonClient{url: server.URL, maxPayload: defaultMaxPayloadBytes, failClosed: true, httpClient: server.Client()}
			defer func() { activeClient = nil }()
			host := newStreamHost(t)
			// CloseStream waits for replay: the fixture must fit more than 2048 chunks.
			host.chunks = make(chan *schemas.BifrostStreamChunk, deltaCount+5)
			host.sendResponses(&schemas.BifrostResponsesStreamResponse{
				Type: schemas.ResponsesStreamResponseTypeOutputItemAdded,
				Item: &schemas.ResponsesMessage{ID: &itemID, Type: bifrost.Ptr(schemas.ResponsesMessageTypeMessage), Role: bifrost.Ptr(schemas.ResponsesInputMessageRoleAssistant)},
			}, false)
			for range deltaCount {
				host.sendResponses(&schemas.BifrostResponsesStreamResponse{
					Type: schemas.ResponsesStreamResponseTypeOutputTextDelta, ItemID: &itemID,
					ContentIndex: bifrost.Ptr(0), Delta: &delta,
					ExtraFields: schemas.BifrostResponseExtraFields{ProviderResponseHeaders: map[string]string{"x-request-id": "transport-metadata-only"}},
				}, false)
			}
			block := schemas.ResponsesMessageContentBlock{Type: schemas.ResponsesOutputMessageContentTypeText, Text: &want}
			item := schemas.ResponsesMessage{
				ID: &itemID, Type: bifrost.Ptr(schemas.ResponsesMessageTypeMessage), Role: bifrost.Ptr(schemas.ResponsesInputMessageRoleAssistant),
				Status: stringPtr("completed"), Content: &schemas.ResponsesMessageContent{ContentBlocks: []schemas.ResponsesMessageContentBlock{block}},
			}
			for _, event := range []*schemas.BifrostResponsesStreamResponse{
				{Type: schemas.ResponsesStreamResponseTypeOutputTextDone, ItemID: &itemID, Text: &want},
				{Type: schemas.ResponsesStreamResponseTypeContentPartDone, ItemID: &itemID, Part: &block},
				{Type: schemas.ResponsesStreamResponseTypeOutputItemDone, Item: &item},
			} {
				host.sendResponses(event, false)
			}
			host.sendResponses(&schemas.BifrostResponsesStreamResponse{
				Type:     schemas.ResponsesStreamResponseTypeCompleted,
				Response: &schemas.BifrostResponsesResponse{Model: "stream-model", Output: []schemas.ResponsesMessage{item}},
			}, true)
			host.close()
			var delivered strings.Builder
			count := 0
			for chunk := range host.chunks {
				result, err := HTTPTransportStreamChunkHook(host.ctx, nil, chunk)
				if err != nil || result == nil || result.BifrostResponsesStreamResponse == nil {
					t.Fatalf("valid Responses replay denied: %v", err)
				}
				if event := result.BifrostResponsesStreamResponse; event.Type == schemas.ResponsesStreamResponseTypeOutputTextDelta {
					delivered.WriteString(*event.Delta)
				}
				count++
			}
			if delivered.String() != want || count != deltaCount+5 || calls.Load() != 1 || host.tracer.snapshots.Load() != 1 {
				t.Fatalf("delivered bytes=%d chunks=%d checks=%d snapshots=%d", delivered.Len(), count, calls.Load(), host.tracer.snapshots.Load())
			}
		})
	}
}

func TestStreamPinnedHostResponsesOversizedContentStillDenied(t *testing.T) {
	for _, snapshotOnly := range []bool{false, true} {
		t.Run(fmt.Sprintf("snapshotOnly=%t", snapshotOnly), func(t *testing.T) {
			calls := streamDaemon(t, `{"clean":true}`)
			activeClient.maxPayload = defaultMaxPayloadBytes
			activeClient.failClosed = false
			host := newStreamHost(t)
			if snapshotOnly {
				host.sendResponses(&schemas.BifrostResponsesStreamResponse{
					Type: schemas.ResponsesStreamResponseTypeOutputItemDone,
					Item: &schemas.ResponsesMessage{
						ID: stringPtr("msg_large"), Type: bifrost.Ptr(schemas.ResponsesMessageTypeMessage),
						Content: &schemas.ResponsesMessageContent{ContentBlocks: []schemas.ResponsesMessageContentBlock{{
							Type: schemas.ResponsesOutputMessageContentTypeText, Text: stringPtr(strings.Repeat("x", defaultMaxPayloadBytes+1)),
						}}},
					},
				}, false)
			} else {
				for _, size := range []int{defaultMaxPayloadBytes / 2, defaultMaxPayloadBytes/2 + 1} {
					host.sendResponses(&schemas.BifrostResponsesStreamResponse{
						Type: schemas.ResponsesStreamResponseTypeOutputTextDelta, ContentIndex: bifrost.Ptr(0),
						Delta: stringPtr(strings.Repeat("x", size)),
					}, false)
				}
			}
			host.sendResponses(&schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeCompleted}, true)
			host.close()
			count := 0
			for chunk := range host.chunks {
				if chunk.BifrostResponsesStreamResponse != nil || chunk.BifrostError == nil {
					t.Fatal("oversized Responses content escaped the gate")
				}
				result, err := HTTPTransportStreamChunkHook(host.ctx, nil, chunk)
				if result != nil {
					t.Fatal("oversized Responses content reached the transport")
				}
				assertStreamError(t, err, "ai_guardian_stream_too_large")
				count++
			}
			if count != 1 || calls.Load() != 0 {
				t.Fatalf("terminal chunks=%d checks=%d", count, calls.Load())
			}
		})
	}
}

func TestStreamPinnedHostResponsesReplayWithTransportBackpressure(t *testing.T) {
	for _, capacity := range []int{0, 1} {
		t.Run(fmt.Sprintf("capacity=%d", capacity), func(t *testing.T) {
			calls := streamDaemon(t, `{"clean":true}`)
			activeClient.maxPayload = defaultMaxPayloadBytes
			host := newStreamHost(t)
			host.chunks = make(chan *schemas.BifrostStreamChunk, capacity)
			const deltaCount = 64
			consumerDone := make(chan struct{})
			var delivered strings.Builder
			count := 0
			go func() {
				defer close(consumerDone)
				for chunk := range host.chunks {
					result, err := HTTPTransportStreamChunkHook(host.ctx, nil, chunk)
					if result == nil || err != nil || result.BifrostResponsesStreamResponse == nil {
						t.Errorf("backpressured Responses replay denied: %v", err)
						continue
					}
					if event := result.BifrostResponsesStreamResponse; event.Type == schemas.ResponsesStreamResponseTypeOutputTextDelta {
						delivered.WriteString(*event.Delta)
					}
					count++
				}
			}()
			producerDone := make(chan struct{})
			go func() {
				defer close(producerDone)
				for range deltaCount {
					host.sendResponses(&schemas.BifrostResponsesStreamResponse{
						Type: schemas.ResponsesStreamResponseTypeOutputTextDelta, ContentIndex: bifrost.Ptr(0), Delta: stringPtr("x"),
					}, false)
				}
				host.sendResponses(&schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeCompleted}, true)
				host.close()
			}()
			for _, done := range []chan struct{}{producerDone, consumerDone} {
				select {
				case <-done:
				case <-time.After(5 * time.Second):
					host.ctx.Cancel()
					t.Fatal("Responses replay deadlocked under transport backpressure")
				}
			}
			if delivered.String() != strings.Repeat("x", deltaCount) || count != deltaCount+1 || calls.Load() != 1 {
				t.Fatalf("delivered bytes=%d chunks=%d checks=%d", delivered.Len(), count, calls.Load())
			}
		})
	}
}
