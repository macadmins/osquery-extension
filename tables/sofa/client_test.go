package sofa

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	_ "embed"

	"github.com/stretchr/testify/assert"
)

//go:embed test_data.json
var testData []byte

func setupTestServer() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("ETag", "feed-v1")
		w.Write(testData) //nolint:errcheck
	}))
}

func TestUnmarshalJSON(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected time.Time
	}{
		{
			name:     "Valid Time String",
			input:    `"2024-05-06T17:02:57+00:00Z"`,
			expected: time.Date(2024, 5, 6, 17, 2, 57, 0, time.UTC),
		},
		{
			name:     "Empty Time String",
			input:    `""`,
			expected: time.Time{},
		},
		// Add more test cases as needed
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var st SofaTime
			err := json.Unmarshal([]byte(tc.input), &st)
			assert.NoError(t, err)

			actual := time.Time(st)
			t.Logf("Actual value: %v", actual) // Print the actual value for debugging

			assert.Equal(t, tc.expected, actual)
		})
	}
}

func TestSOFACacheRevalidatesOnlySuccessfulResponses(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodGet, r.Method)
		assert.Equal(t, "test agent", r.UserAgent())
		switch requests.Add(1) {
		case 1:
			assert.Empty(t, r.Header.Get("If-None-Match"))
			w.Header().Set("ETag", "feed-v1")
			w.Write(testData) //nolint:errcheck
		case 2:
			assert.Equal(t, "feed-v1", r.Header.Get("If-None-Match"))
			w.Header().Set("ETag", "feed-v2")
			w.Write([]byte("{}")) //nolint:errcheck
		case 3:
			assert.Equal(t, "feed-v1", r.Header.Get("If-None-Match"))
			w.WriteHeader(http.StatusNotModified)
		default:
			t.Error("unexpected feed request")
		}
	}))
	defer server.Close()

	legacyPath := filepath.Join(t.TempDir(), "legacy.json")
	if err := os.WriteFile(legacyPath, []byte("legacy sentinel"), 0600); err != nil {
		t.Fatal(err)
	}
	client, err := NewSofaClient(WithURL(server.URL), WithHTTPClient(server.Client()),
		WithUserAgent("test agent"), WithLocalCache(legacyPath, legacyPath))
	if err != nil {
		t.Fatal(err)
	}

	root, err := client.downloadSofaJSON(t.Context())
	assert.NoError(t, err)
	assert.NotEmpty(t, root.OSVersions)
	cached, err := client.downloadSofaJSON(t.Context())
	assert.NoError(t, err)
	assert.Equal(t, root, cached)
	assert.EqualValues(t, 1, requests.Load())

	client.cache.expires = time.Time{}
	_, err = client.downloadSofaJSON(t.Context())
	assert.ErrorContains(t, err, "no OS versions")
	revalidated, err := client.downloadSofaJSON(t.Context())
	assert.NoError(t, err)
	assert.Equal(t, root, revalidated)

	legacy, err := os.ReadFile(legacyPath)
	assert.NoError(t, err)
	assert.Equal(t, "legacy sentinel", string(legacy))
}

func TestSOFAFeedSeparatesEndpointsAndRejectsRedirects(t *testing.T) {
	source := setupTestServer()
	defer source.Close()
	var redirectRequests atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirectRequests.Add(1)
		w.Write(testData) //nolint:errcheck
	}))
	defer target.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Empty(t, r.Header.Get("If-None-Match"))
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer redirect.Close()

	first, err := NewSofaClient(WithUserAgent("test"), WithURL(source.URL))
	if err != nil {
		t.Fatal(err)
	}
	_, err = first.downloadSofaJSON(t.Context())
	assert.NoError(t, err)
	second, err := NewSofaClient(WithUserAgent("test"), WithURL(redirect.URL))
	if err != nil {
		t.Fatal(err)
	}
	_, err = second.downloadSofaJSON(t.Context())
	assert.ErrorContains(t, err, "HTTP 302")
	assert.Zero(t, redirectRequests.Load())
}

func TestSOFAFeedBodyLimits(t *testing.T) {
	var compressed bytes.Buffer
	gz := gzip.NewWriter(&compressed)
	if _, err := io.Copy(gz, strings.NewReader(strings.Repeat("x", maxFeedBytes+1))); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name      string
		body      io.Reader
		encoding  string
		wantError string
	}{
		{"compressed size limit", &compressed, "gzip", "size limit"},
		{"plain size limit", strings.NewReader(strings.Repeat("x", maxFeedBytes+1)), "", "size limit"},
		{"invalid gzip header", strings.NewReader("invalid gzip"), "gzip", "opening SOFA gzip response"},
		{"unknown encoding", strings.NewReader(""), "br", "unsupported SOFA response encoding"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, err := readFeedBody(&http.Response{
				Body:   io.NopCloser(tc.body),
				Header: http.Header{"Content-Encoding": {tc.encoding}},
			})
			assert.ErrorContains(t, err, tc.wantError)
			assert.Empty(t, data)
		})
	}
}

func TestDeploymentSOFAFeedURL(t *testing.T) {
	t.Setenv(feedURLSetting, "https://mirror.example.test/sofa.json")
	client, err := NewSofaClient(WithUserAgent("test"))
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, "https://mirror.example.test/sofa.json", client.endpoint)

	for _, endpoint := range []string{
		"http://mirror.example.test/sofa.json",
		"https://user:pass@mirror.example.test/sofa.json",
		"https://mirror.example.test/sofa.json?token=secret",
	} {
		t.Setenv(feedURLSetting, endpoint)
		_, err := NewSofaClient(WithUserAgent("test"))
		assert.Error(t, err)
	}
}

func TestBuildUserAgent(t *testing.T) {
	version := "1.0.0"
	expectedUserAgent := "macadmins-osquery-extension/1.0.0"
	userAgent := BuildUserAgent(version)

	assert.Equal(t, expectedUserAgent, userAgent)
}
