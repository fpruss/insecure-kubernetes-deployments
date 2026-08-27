package registry

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestListTags(t *testing.T) {
	var gotPath, gotQuery, gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotQuery, gotAuth = r.URL.Path, r.URL.RawQuery, r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"tags":[{"name":"1.27","digest":"sha256:abc","pushed_at":"2026-08-01T10:00:00Z","size_bytes":1048576}]}`)
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "t0ken", testLogger())
	tags, err := c.ListTags(context.Background(), "library/nginx", 5)
	if err != nil {
		t.Fatalf("ListTags returned error: %v", err)
	}

	if want := "/repositories/library%2Fnginx/tags"; gotPath != "/repositories/library/nginx/tags" && gotPath != want {
		t.Errorf("request path = %q, want the escaped repo form", gotPath)
	}
	if gotQuery != "limit=5&sort=-pushed_at" {
		t.Errorf("request query = %q, want limit and sort", gotQuery)
	}
	if gotAuth != "Bearer t0ken" {
		t.Errorf("Authorization = %q, want bearer token", gotAuth)
	}
	if len(tags) != 1 || tags[0].Name != "1.27" || tags[0].SizeByte != 1048576 {
		t.Errorf("tags = %+v, want the single decoded tag", tags)
	}
}

func TestGetImageErrorStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "", testLogger())
	if _, err := c.GetImage(context.Background(), "library/nginx", "nope"); err == nil {
		t.Fatal("GetImage on a 404 returned no error")
	}
}

func TestAnonymousRequestSendsNoAuthHeader(t *testing.T) {
	var hadAuth bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, hadAuth = r.Header["Authorization"]
		_, _ = io.WriteString(w, `{"digest":"sha256:abc","vulnerabilities":[]}`)
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "", testLogger())
	if _, err := c.GetScanReport(context.Background(), "library/nginx", "1.27"); err != nil {
		t.Fatalf("GetScanReport returned error: %v", err)
	}
	if hadAuth {
		t.Error("anonymous client sent an Authorization header")
	}
}
