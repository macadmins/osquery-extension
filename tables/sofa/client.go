package sofa

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/macadmins/osquery-extension/pkg/utils"
)

const SofaV1URL = "https://sofafeed.macadmins.io/v1/macos_data_feed.json"

const (
	feedURLSetting = "MACADMINS_SOFA_FEED_URL"
	feedTimeout    = 10 * time.Second
	feedCacheTTL   = 5 * time.Minute
	maxFeedBytes   = 8 << 20
)

type SofaClient struct {
	endpoint   string
	httpClient *http.Client
	userAgent  string
	cache      *feedCache
}

// Keep one validated response per cache. A channel serializes refreshes and lets
// queries stop waiting when their context is cancelled.
type feedCache struct {
	refresh  chan struct{}
	endpoint string
	etag     string
	data     []byte
	expires  time.Time
}

func newFeedCache() *feedCache {
	return &feedCache{refresh: make(chan struct{}, 1)}
}

var sharedFeedCache = newFeedCache()

type SofaTime time.Time

func (t SofaTime) String() string {
	return time.Time(t).String()
}

func (t SofaTime) MarshalJSON() ([]byte, error) {
	return []byte(`"` + time.Time(t).UTC().Format("2006-01-02T15:04:05Z") + `"`), nil
}

func (t *SofaTime) UnmarshalJSON(b []byte) (err error) {
	s := strings.Trim(string(b), "\"")
	// Remove trailing 'Z' to handle fixed timezone offset
	s = strings.TrimSuffix(s, "Z")

	if s == "" {
		return nil // Handle empty time string
	}

	// Manually parse the time string with timezone offset
	parsedTime, err := time.Parse("2006-01-02T15:04:05-07:00", s)
	if err != nil {
		return err
	}
	*t = SofaTime(parsedTime.UTC())
	return nil
}

// WithLocalCache is retained for compatibility with callers of the Go API.
// Deprecated: SOFA no longer uses on-disk cache files.
func WithLocalCache(_, _ string) Option {
	return func(*SofaClient) {}
}

func WithUserAgent(userAgent string) Option {
	return func(s *SofaClient) {
		s.userAgent = userAgent
	}
}

// WithCacheDir is retained for compatibility with callers of the Go API.
// Deprecated: SOFA no longer uses an on-disk cache directory.
func WithCacheDir(_ string) Option {
	return func(*SofaClient) {}
}

// WithURL selects a feed for Go callers. Pass only a trusted URL from deployment
// configuration. A SQL constraint cannot select the endpoint.
func WithURL(endpoint string) Option {
	return func(s *SofaClient) {
		s.endpoint = endpoint
	}
}

func WithHTTPClient(client *http.Client) Option {
	return func(s *SofaClient) {
		s.httpClient = client
	}
}

// WithFileSystem is retained for compatibility with callers of the Go API.
// Deprecated: SOFA no longer uses the filesystem.
func WithFileSystem(_ utils.FileSystem) Option {
	return func(*SofaClient) {}
}

func NewSofaClient(opts ...Option) (*SofaClient, error) {
	s := &SofaClient{}
	for _, opt := range opts {
		opt(s)
	}

	if s.userAgent == "" {
		return nil, errors.New("user agent is required")
	}

	fromDeployment := s.endpoint == ""
	if fromDeployment {
		s.endpoint = strings.TrimSpace(os.Getenv(feedURLSetting))
		if s.endpoint == "" {
			s.endpoint = SofaV1URL
		}
	}
	endpoint, err := url.Parse(s.endpoint)
	if err != nil || endpoint.Hostname() == "" || endpoint.User != nil || endpoint.Fragment != "" {
		return nil, errors.New("invalid SOFA feed URL")
	}
	if endpoint.Scheme != "https" && (fromDeployment || endpoint.Scheme != "http") {
		return nil, errors.New("SOFA feed URL must use HTTPS")
	}
	if fromDeployment && (endpoint.RawQuery != "" || endpoint.ForceQuery) {
		return nil, errors.New("SOFA feed URL from deployment configuration must not contain a query string")
	}

	s.cache = sharedFeedCache
	if s.httpClient == nil {
		s.httpClient = &http.Client{
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	} else {
		// A caller's custom transport may authenticate differently or return a
		// different response for the same URL. Keep it out of the shared cache.
		s.cache = newFeedCache()
	}

	return s, nil
}

func (s *SofaClient) downloadSofaJSON(ctx context.Context) (Root, error) {
	ctx, cancel := context.WithTimeout(ctx, feedTimeout)
	defer cancel()

	cache := s.cache
	select {
	case cache.refresh <- struct{}{}:
		defer func() { <-cache.refresh }()
	case <-ctx.Done():
		return Root{}, ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return Root{}, err
	}

	var etag string
	if cache.endpoint == s.endpoint {
		if time.Now().Before(cache.expires) {
			return parseFeed(cache.data)
		}
		etag = cache.etag
	}

	data, responseETag, notModified, err := s.fetchFeed(ctx, etag)
	if err != nil {
		return Root{}, err
	}
	if notModified {
		cache.expires = time.Now().Add(feedCacheTTL)
		return parseFeed(cache.data)
	}

	root, err := parseFeed(data)
	if err != nil {
		return Root{}, err
	}
	cache.endpoint = s.endpoint
	cache.etag = responseETag
	cache.data = data
	cache.expires = time.Now().Add(feedCacheTTL)
	return root, nil
}

func (s *SofaClient) fetchFeed(ctx context.Context, etag string) (data []byte, responseETag string, notModified bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.endpoint, nil)
	if err != nil {
		return nil, "", false, err
	}
	req.Header.Set("User-Agent", s.userAgent)
	req.Header.Set("Accept-Encoding", "gzip")
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, "", false, err
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode == http.StatusNotModified && etag != "" {
		return nil, "", true, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", false, fmt.Errorf("SOFA feed returned HTTP %d", resp.StatusCode)
	}

	body, err := readFeedBody(resp)
	if err != nil {
		return nil, "", false, err
	}
	return body, resp.Header.Get("ETag"), false, nil
}

func readFeedBody(resp *http.Response) ([]byte, error) {
	var reader io.Reader = resp.Body
	switch strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding"))) {
	case "", "identity":
	case "gzip":
		gz, err := gzip.NewReader(resp.Body)
		if err != nil {
			return nil, fmt.Errorf("opening SOFA gzip response: %w", err)
		}
		defer func() {
			if err := gz.Close(); err != nil {
				log.Printf("close SOFA gzip reader: %v", err)
			}
		}()
		reader = gz
	default:
		return nil, errors.New("unsupported SOFA response encoding")
	}

	data, err := io.ReadAll(io.LimitReader(reader, maxFeedBytes+1))
	if err != nil {
		return nil, fmt.Errorf("reading SOFA feed: %w", err)
	}
	if len(data) > maxFeedBytes {
		return nil, errors.New("SOFA feed exceeds the response size limit")
	}
	return data, nil
}

func parseFeed(data []byte) (Root, error) {
	var root Root
	if err := json.Unmarshal(data, &root); err != nil {
		return Root{}, fmt.Errorf("decoding SOFA feed: %w", err)
	}
	if len(root.OSVersions) == 0 {
		return Root{}, errors.New("SOFA feed has no OS versions")
	}
	return root, nil
}

func BuildUserAgent(version string) string {
	return "macadmins-osquery-extension/" + version
}
