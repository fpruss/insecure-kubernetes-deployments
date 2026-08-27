// Package registry is a small HTTP client for a container image registry's
// metadata API. It covers the three read endpoints imgscan needs: tag
// listings, image details, and vulnerability scan results.
package registry

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"time"
)

const defaultBaseURL = "https://registry.example.com/api/v1"

// BaseURL returns the API base URL, honouring REGISTRY_URL.
func BaseURL() string {
	if u := os.Getenv("REGISTRY_URL"); u != "" {
		return u
	}
	return defaultBaseURL
}

// Client talks to the registry metadata API. Construct it with NewClient.
type Client struct {
	baseURL string
	token   string
	logger  *slog.Logger
	http    *http.Client
}

// NewClient returns a Client for baseURL. An empty token sends unauthenticated
// requests, which public registries accept.
func NewClient(baseURL, token string, logger *slog.Logger) *Client {
	return &Client{
		baseURL: baseURL,
		token:   token,
		logger:  logger,
		http:    &http.Client{Timeout: 20 * time.Second},
	}
}

// Tag is one entry of a repository's tag listing.
type Tag struct {
	Name     string    `json:"name"`
	Digest   string    `json:"digest"`
	Pushed   time.Time `json:"pushed_at"`
	SizeByte int64     `json:"size_bytes"`
}

// Image is the detail record for a single repo:tag.
type Image struct {
	Repository string    `json:"repository"`
	Tag        string    `json:"tag"`
	Digest     string    `json:"digest"`
	Platform   string    `json:"platform"`
	SizeByte   int64     `json:"size_bytes"`
	Pushed     time.Time `json:"pushed_at"`
}

// Vulnerability is one finding from the registry's scanner.
type Vulnerability struct {
	ID        string `json:"id"`
	Package   string `json:"package"`
	Version   string `json:"version"`
	Severity  string `json:"severity"`
	FixedIn   string `json:"fixed_in"`
	Reference string `json:"reference"`
}

// ScanReport is the scanner's result set for a single image.
type ScanReport struct {
	Digest          string          `json:"digest"`
	ScannedAt       time.Time       `json:"scanned_at"`
	Vulnerabilities []Vulnerability `json:"vulnerabilities"`
}

// ListTags returns the repository's tags, newest first, capped at limit
// (limit <= 0 means the API default).
func (c *Client) ListTags(ctx context.Context, repo string, limit int) ([]Tag, error) {
	q := url.Values{"sort": {"-pushed_at"}}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	var out struct {
		Tags []Tag `json:"tags"`
	}
	path := fmt.Sprintf("/repositories/%s/tags", url.PathEscape(repo))
	if err := c.get(ctx, path, q, &out); err != nil {
		return nil, err
	}
	return out.Tags, nil
}

// GetImage returns the detail record for repo:tag.
func (c *Client) GetImage(ctx context.Context, repo, tag string) (*Image, error) {
	var out Image
	path := fmt.Sprintf("/repositories/%s/images/%s", url.PathEscape(repo), url.PathEscape(tag))
	if err := c.get(ctx, path, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetScanReport returns the scanner's report for repo:tag.
func (c *Client) GetScanReport(ctx context.Context, repo, tag string) (*ScanReport, error) {
	var out ScanReport
	path := fmt.Sprintf("/repositories/%s/images/%s/scan", url.PathEscape(repo), url.PathEscape(tag))
	if err := c.get(ctx, path, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// get performs a GET against path and decodes the JSON body into v.
func (c *Client) get(ctx context.Context, path string, q url.Values, v any) error {
	endpoint := c.baseURL + path
	if len(q) > 0 {
		endpoint += "?" + q.Encode()
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return fmt.Errorf("building request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}

	c.logger.Debug("registry request", "method", http.MethodGet, "path", path)
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("calling registry: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("registry returned %s for %s", resp.Status, path)
	}
	if err := json.NewDecoder(resp.Body).Decode(v); err != nil {
		return fmt.Errorf("decoding response: %w", err)
	}
	return nil
}
