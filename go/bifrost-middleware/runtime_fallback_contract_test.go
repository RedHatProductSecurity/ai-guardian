package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	bifrost "github.com/maximhq/bifrost/core"
	"github.com/maximhq/bifrost/core/schemas"
)

const runtimeContractBlockedMarker = "synthetic-block-marker"

// runtimeContractPlugin adapts the exported plugin functions to Bifrost's
// in-process LLMPlugin interface. This exercises the same hook pipeline as the
// native plugin, rather than calling PreLLMHook outside Bifrost.
type runtimeContractPlugin struct{}

func (runtimeContractPlugin) GetName() string { return PluginName }

func (runtimeContractPlugin) Cleanup() error { return Cleanup() }

func (runtimeContractPlugin) PreRequestHook(ctx *schemas.BifrostContext, request *schemas.BifrostRequest) error {
	return PreRequestHook(ctx, request)
}

func (runtimeContractPlugin) PreLLMHook(ctx *schemas.BifrostContext, request *schemas.BifrostRequest) (*schemas.BifrostRequest, *schemas.LLMPluginShortCircuit, error) {
	return PreLLMHook(ctx, request)
}

func (runtimeContractPlugin) PostLLMHook(ctx *schemas.BifrostContext, response *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) (*schemas.BifrostResponse, *schemas.BifrostError, error) {
	return PostLLMHook(ctx, response, bifrostErr)
}

// runtimeContractAccount is the smallest account implementation needed to run
// Bifrost's real provider queues without loading credentials or configuration
// from a developer machine.
type runtimeContractAccount struct {
	mu      sync.RWMutex
	configs map[schemas.ModelProvider]*schemas.ProviderConfig
	keys    map[schemas.ModelProvider][]schemas.Key
}

func newRuntimeContractAccount() *runtimeContractAccount {
	return &runtimeContractAccount{
		configs: make(map[schemas.ModelProvider]*schemas.ProviderConfig),
		keys:    make(map[schemas.ModelProvider][]schemas.Key),
	}
}

func (account *runtimeContractAccount) addProvider(provider schemas.ModelProvider, baseURL string) {
	account.mu.Lock()
	defer account.mu.Unlock()
	account.configs[provider] = &schemas.ProviderConfig{
		NetworkConfig: schemas.NetworkConfig{
			BaseURL:                        baseURL,
			DefaultRequestTimeoutInSeconds: 5,
			MaxRetries:                     0,
			RetryBackoffInitial:            time.Millisecond,
			RetryBackoffMax:                time.Millisecond,
		},
		ConcurrencyAndBufferSize: schemas.ConcurrencyAndBufferSize{
			Concurrency: 1,
			BufferSize:  1,
		},
	}
	account.keys[provider] = []schemas.Key{{
		ID:     fmt.Sprintf("runtime-contract-%s", provider),
		Value:  *schemas.NewSecretVar("runtime-contract-provider-key"),
		Models: schemas.WhiteList{"*"},
		Weight: 100,
	}}
}

func (account *runtimeContractAccount) GetConfiguredProviders() ([]schemas.ModelProvider, error) {
	account.mu.RLock()
	defer account.mu.RUnlock()
	providers := make([]schemas.ModelProvider, 0, len(account.configs))
	for provider := range account.configs {
		providers = append(providers, provider)
	}
	return providers, nil
}

func (account *runtimeContractAccount) GetConfigForProvider(provider schemas.ModelProvider) (*schemas.ProviderConfig, error) {
	account.mu.RLock()
	defer account.mu.RUnlock()
	config, ok := account.configs[provider]
	if !ok {
		return nil, fmt.Errorf("provider %s is not configured", provider)
	}
	copy := *config
	return &copy, nil
}

func (account *runtimeContractAccount) GetKeysForProvider(_ context.Context, provider schemas.ModelProvider) ([]schemas.Key, error) {
	account.mu.RLock()
	defer account.mu.RUnlock()
	keys, ok := account.keys[provider]
	if !ok {
		return nil, fmt.Errorf("provider %s has no keys", provider)
	}
	return append([]schemas.Key(nil), keys...), nil
}

func newRuntimeContractBifrost(t *testing.T, daemonURL, primaryURL, fallbackURL string) *bifrost.Bifrost {
	t.Helper()

	account := newRuntimeContractAccount()
	account.addProvider(schemas.Gemini, primaryURL)
	account.addProvider(schemas.OpenRouter, fallbackURL)

	// The test daemon is intentionally wired through the same client used by the
	// exported hooks. No environment or protected deployment credentials enter
	// the test process.
	activeClient = &daemonClient{
		url:        daemonURL,
		maxPayload: 4096,
		httpClient: &http.Client{Timeout: 5 * time.Second},
		failClosed: true,
	}

	client, err := bifrost.Init(context.Background(), schemas.BifrostConfig{
		Account:    account,
		Logger:     bifrost.NewDefaultLogger(schemas.LogLevelError),
		LLMPlugins: []schemas.LLMPlugin{runtimeContractPlugin{}},
	})
	if err != nil {
		activeClient = nil
		t.Fatalf("initialize Bifrost: %v", err)
	}
	t.Cleanup(func() {
		client.Shutdown()
		activeClient = nil
	})
	return client
}

func writeOpenRouterSuccess(writer http.ResponseWriter) {
	writer.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(writer, `{"id":"fallback-response","object":"chat.completion","created":1,"model":"openai/gpt-4o-mini","choices":[{"index":0,"message":{"role":"assistant","content":"fallback response"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`)
}

func TestRuntimeContractUsesBifrostFallbackLoop(t *testing.T) {
	t.Run("clean request reaches the configured fallback", func(t *testing.T) {
		var daemonRequests atomic.Int32
		var primaryRequests atomic.Int32
		var fallbackRequests atomic.Int32
		var daemonBodiesMu sync.Mutex
		var daemonBodies []string

		daemon := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			body, err := io.ReadAll(request.Body)
			if err != nil {
				writer.WriteHeader(http.StatusBadRequest)
				return
			}
			daemonRequests.Add(1)
			daemonBodiesMu.Lock()
			daemonBodies = append(daemonBodies, string(body))
			daemonBodiesMu.Unlock()
			_, _ = io.WriteString(writer, `{"clean":true,"blocked":false}`)
		}))
		defer daemon.Close()

		primary := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
			primaryRequests.Add(1)
			writer.Header().Set("Content-Type", "application/json")
			writer.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(writer, `{"error":{"message":"primary unavailable","type":"server_error"}}`)
		}))
		defer primary.Close()

		fallback := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
			fallbackRequests.Add(1)
			writeOpenRouterSuccess(writer)
		}))
		defer fallback.Close()

		client := newRuntimeContractBifrost(t, daemon.URL, primary.URL, fallback.URL)
		prompt := "runtime clean fallback prompt"
		response, bifrostErr := client.ChatCompletionRequest(nil, &schemas.BifrostChatRequest{
			Provider: schemas.Gemini,
			Model:    "gemini-2.5-flash",
			Input: []schemas.ChatMessage{{
				Role:    schemas.ChatMessageRoleUser,
				Content: &schemas.ChatMessageContent{ContentStr: &prompt},
			}},
			Fallbacks: []schemas.Fallback{{
				Provider: schemas.OpenRouter,
				Model:    "openai/gpt-4o-mini",
			}},
		})
		if bifrostErr != nil {
			t.Fatalf("clean request failed: %s", bifrostErr.Error.Message)
		}
		if response == nil || len(response.Choices) != 1 || response.Choices[0].Message == nil {
			t.Fatalf("clean request returned an incomplete response: %+v", response)
		}
		if response.Choices[0].Message.Content == nil || response.Choices[0].Message.Content.ContentStr == nil || *response.Choices[0].Message.Content.ContentStr != "fallback response" {
			t.Fatalf("unexpected fallback response: %+v", response.Choices[0].Message)
		}
		if response.ExtraFields.Provider != schemas.OpenRouter {
			t.Fatalf("response provider = %q, want %q", response.ExtraFields.Provider, schemas.OpenRouter)
		}
		if primaryRequests.Load() != 1 || fallbackRequests.Load() != 1 {
			t.Fatalf("provider requests = primary %d, fallback %d; want one each", primaryRequests.Load(), fallbackRequests.Load())
		}
		if daemonRequests.Load() != 4 {
			t.Fatalf("daemon requests = %d; want primary pre-hook, primary error, fallback pre-hook, and fallback post-hook", daemonRequests.Load())
		}
		daemonBodiesMu.Lock()
		defer daemonBodiesMu.Unlock()
		for _, body := range daemonBodies {
			if strings.Contains(body, "runtime-contract-provider-key") {
				t.Fatalf("provider credential leaked into daemon request: %s", body)
			}
		}
	})

	t.Run("blocked request is terminal before fallback", func(t *testing.T) {
		var daemonRequests atomic.Int32
		var primaryRequests atomic.Int32
		var fallbackRequests atomic.Int32

		daemon := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			body, err := io.ReadAll(request.Body)
			if err != nil {
				writer.WriteHeader(http.StatusBadRequest)
				return
			}
			daemonRequests.Add(1)
			if !strings.Contains(string(body), runtimeContractBlockedMarker) {
				writer.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = io.WriteString(writer, `{"blocked":true,"reason_code":"secret"}`)
		}))
		defer daemon.Close()

		primary := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
			primaryRequests.Add(1)
			writeOpenRouterSuccess(writer)
		}))
		defer primary.Close()
		fallback := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
			fallbackRequests.Add(1)
			writeOpenRouterSuccess(writer)
		}))
		defer fallback.Close()

		client := newRuntimeContractBifrost(t, daemon.URL, primary.URL, fallback.URL)
		prompt := "request containing " + runtimeContractBlockedMarker
		response, bifrostErr := client.ChatCompletionRequest(nil, &schemas.BifrostChatRequest{
			Provider: schemas.Gemini,
			Model:    "gemini-2.5-flash",
			Input: []schemas.ChatMessage{{
				Role:    schemas.ChatMessageRoleUser,
				Content: &schemas.ChatMessageContent{ContentStr: &prompt},
			}},
			Fallbacks: []schemas.Fallback{{
				Provider: schemas.OpenRouter,
				Model:    "openai/gpt-4o-mini",
			}},
		})
		if response != nil {
			t.Fatalf("blocked request returned a response: %+v", response)
		}
		if bifrostErr == nil || bifrostErr.Error == nil || bifrostErr.Error.Code == nil || *bifrostErr.Error.Code != "ai_guardian_denied" {
			t.Fatalf("blocked request error = %+v; want ai_guardian_denied", bifrostErr)
		}
		if bifrostErr.StatusCode == nil || *bifrostErr.StatusCode != http.StatusForbidden {
			t.Fatalf("blocked request status = %v; want %d", bifrostErr.StatusCode, http.StatusForbidden)
		}
		if bifrostErr.AllowFallbacks == nil || *bifrostErr.AllowFallbacks {
			t.Fatalf("blocked request AllowFallbacks = %v; want false", bifrostErr.AllowFallbacks)
		}
		if daemonRequests.Load() != 1 || primaryRequests.Load() != 0 || fallbackRequests.Load() != 0 {
			t.Fatalf("blocked request counts = daemon %d, primary %d, fallback %d; want 1, 0, 0", daemonRequests.Load(), primaryRequests.Load(), fallbackRequests.Load())
		}
	})
}
