package main

import (
	"fmt"
	"strings"
)

// severityRank orders the scanner's severity labels from least to most
// serious. Unknown labels rank below everything so that --min-severity never
// silently drops findings we don't recognise.
var severityRank = map[string]int{
	"unknown":  0,
	"low":      1,
	"medium":   2,
	"high":     3,
	"critical": 4,
}

// parseImageRef splits "repo:tag" into its parts. The tag is required — an
// implicit ":latest" would make scan output ambiguous about what was scanned.
// Registry hosts and ports are preserved ("host:5000/team/app:v1" works)
// because only the final colon is treated as the tag separator.
func parseImageRef(ref string) (repo, tag string, err error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return "", "", fmt.Errorf("empty image reference")
	}
	i := strings.LastIndex(ref, ":")
	if i < 0 || strings.Contains(ref[i+1:], "/") {
		return "", "", fmt.Errorf("image reference %q is missing a tag (want repo:tag)", ref)
	}
	repo, tag = ref[:i], ref[i+1:]
	if repo == "" || tag == "" {
		return "", "", fmt.Errorf("image reference %q has an empty repo or tag", ref)
	}
	return repo, tag, nil
}

// parseSeverity normalises a severity label and reports whether it is known.
func parseSeverity(s string) (string, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	_, ok := severityRank[s]
	return s, ok
}

// atLeast reports whether severity is at or above min. Both arguments are
// expected to be normalised by parseSeverity.
func atLeast(severity, min string) bool {
	return severityRank[severity] >= severityRank[min]
}
