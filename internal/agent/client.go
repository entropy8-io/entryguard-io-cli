package agent

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/entryguard-io/cli/internal/agent/forwardauth"
)

type Client struct {
	baseURL    string
	apiKey     string
	httpClient *http.Client
}

func NewClient(baseURL, apiKey string) *Client {
	return &Client{
		baseURL: baseURL,
		apiKey:  apiKey,
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
		},
	}
}

func (c *Client) Register(req RegisterRequest) (*AgentResponse, error) {
	var resp AgentResponse
	if err := c.doJSON("POST", "/agents/register", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (c *Client) PollCommands() ([]Command, error) {
	var commands []Command
	if err := c.doJSON("GET", "/agents/commands/poll", nil, &commands); err != nil {
		return nil, err
	}
	return commands, nil
}

func (c *Client) ReportResult(commandID string, req CommandResultRequest) error {
	return c.doJSON("POST", fmt.Sprintf("/agents/commands/%s/result", commandID), req, nil)
}

func (c *Client) Heartbeat(req HeartbeatRequest) (*AgentResponse, error) {
	var resp AgentResponse
	if err := c.doJSON("POST", "/agents/heartbeat", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// FetchForwardAuthPolicies gets the allowlists this agent serves forward-auth decisions from.
// Passing the ETag of the previous answer lets the server reply 304 when nothing changed.
func (c *Client) FetchForwardAuthPolicies(etag string) (*forwardauth.PoliciesResponse, string, bool, error) {
	req, err := http.NewRequest("GET", c.baseURL+"/agents/forward-auth/policies", nil)
	if err != nil {
		return nil, "", false, fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("X-API-Key", c.apiKey)
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, "", false, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		return nil, etag, true, nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, "", false, fmt.Errorf("failed to read response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", false, fmt.Errorf("API error (HTTP %d): %s", resp.StatusCode, truncate(string(body), 200))
	}
	var policies forwardauth.PoliciesResponse
	if err := json.Unmarshal(body, &policies); err != nil {
		return nil, "", false, fmt.Errorf("failed to parse response: %w", err)
	}
	return &policies, resp.Header.Get("ETag"), false, nil
}

// ExchangeForwardAuthCode trades a one-time sign-in code (from a browser arriving at
// /.entryguard/callback) for an access token.
func (c *Client) ExchangeForwardAuthCode(code string) (*forwardauth.ExchangeResponse, error) {
	var resp forwardauth.ExchangeResponse
	if err := c.doJSON("POST", "/agents/forward-auth/exchange", map[string]string{"code": code}, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}

func (c *Client) doJSON(method, path string, body any, result any) error {
	var bodyReader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("failed to marshal request: %w", err)
		}
		bodyReader = bytes.NewReader(data)
	}

	url := c.baseURL + path
	req, err := http.NewRequest(method, url, bodyReader)
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("X-API-Key", c.apiKey)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("failed to read response: %w", err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("API error (HTTP %d): %s", resp.StatusCode, string(respBody))
	}

	if result != nil && len(respBody) > 0 {
		if err := json.Unmarshal(respBody, result); err != nil {
			return fmt.Errorf("failed to parse response: %w", err)
		}
	}

	return nil
}
