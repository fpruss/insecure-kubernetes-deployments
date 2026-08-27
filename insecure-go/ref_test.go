package main

import "testing"

func TestParseImageRef(t *testing.T) {
	cases := []struct {
		in      string
		repo    string
		tag     string
		wantErr bool
	}{
		{in: "library/nginx:1.27", repo: "library/nginx", tag: "1.27"},
		{in: "  nginx:latest  ", repo: "nginx", tag: "latest"},
		{in: "host:5000/team/app:v1", repo: "host:5000/team/app", tag: "v1"},
		{in: "nginx", wantErr: true},
		{in: "host:5000/team/app", wantErr: true},
		{in: "nginx:", wantErr: true},
		{in: ":1.27", wantErr: true},
		{in: "", wantErr: true},
	}
	for _, c := range cases {
		repo, tag, err := parseImageRef(c.in)
		if c.wantErr {
			if err == nil {
				t.Errorf("parseImageRef(%q) = (%q, %q), want error", c.in, repo, tag)
			}
			continue
		}
		if err != nil {
			t.Errorf("parseImageRef(%q) returned error: %v", c.in, err)
			continue
		}
		if repo != c.repo || tag != c.tag {
			t.Errorf("parseImageRef(%q) = (%q, %q), want (%q, %q)", c.in, repo, tag, c.repo, c.tag)
		}
	}
}

func TestParseSeverity(t *testing.T) {
	if s, ok := parseSeverity(" HIGH "); !ok || s != "high" {
		t.Errorf(`parseSeverity(" HIGH ") = (%q, %v), want ("high", true)`, s, ok)
	}
	if _, ok := parseSeverity("catastrophic"); ok {
		t.Error(`parseSeverity("catastrophic") reported a known severity`)
	}
}

func TestAtLeast(t *testing.T) {
	if !atLeast("critical", "high") {
		t.Error("critical should pass a high threshold")
	}
	if atLeast("low", "medium") {
		t.Error("low should not pass a medium threshold")
	}
	if !atLeast("unknown", "unknown") {
		t.Error("unknown should pass an unknown threshold")
	}
}
