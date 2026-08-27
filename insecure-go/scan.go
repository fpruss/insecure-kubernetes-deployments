package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"sort"

	"github.com/latiotech/insecure-kubernetes-deployments/insecure-go/pkg/registry"
)

type scanOutput struct {
	Repository  string         `json:"repository"`
	Tag         string         `json:"tag"`
	Digest      string         `json:"digest"`
	ScannedAt   string         `json:"scanned_at"`
	MinSeverity string         `json:"min_severity"`
	Total       int            `json:"total"`
	BySeverity  map[string]int `json:"by_severity"`
	Worst       []findingBrief `json:"worst,omitempty"`
}

type findingBrief struct {
	ID       string `json:"id"`
	Package  string `json:"package"`
	Version  string `json:"version"`
	Severity string `json:"severity"`
	FixedIn  string `json:"fixed_in,omitempty"`
}

// worstLimit caps how many individual findings the summary lists; the full
// report is what the registry UI is for.
const worstLimit = 10

func runScan(ctx context.Context, client *registry.Client, logger *slog.Logger, args []string) error {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	image := fs.String("image", "", "Image reference as repo:tag — required")
	minSeverity := fs.String("min-severity", "low", "Lowest severity to count (unknown|low|medium|high|critical)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	repo, tag, err := parseImageRef(*image)
	if err != nil {
		return err
	}
	min, ok := parseSeverity(*minSeverity)
	if !ok {
		return fmt.Errorf("unknown --min-severity %q: want unknown, low, medium, high or critical", *minSeverity)
	}

	logger.Debug("fetching scan report", "repo", repo, "tag", tag, "min_severity", min)
	report, err := client.GetScanReport(ctx, repo, tag)
	if err != nil {
		return err
	}

	out := scanOutput{
		Repository:  repo,
		Tag:         tag,
		Digest:      report.Digest,
		ScannedAt:   report.ScannedAt.Format("2006-01-02T15:04:05Z07:00"),
		MinSeverity: min,
		BySeverity:  map[string]int{},
	}

	kept := make([]registry.Vulnerability, 0, len(report.Vulnerabilities))
	for _, v := range report.Vulnerabilities {
		sev, known := parseSeverity(v.Severity)
		if !known {
			sev = "unknown"
		}
		if !atLeast(sev, min) {
			continue
		}
		out.BySeverity[sev]++
		out.Total++
		kept = append(kept, registry.Vulnerability{
			ID: v.ID, Package: v.Package, Version: v.Version, Severity: sev, FixedIn: v.FixedIn,
		})
	}

	// Most severe first, then by ID so repeated runs produce stable output.
	sort.SliceStable(kept, func(i, j int) bool {
		if severityRank[kept[i].Severity] != severityRank[kept[j].Severity] {
			return severityRank[kept[i].Severity] > severityRank[kept[j].Severity]
		}
		return kept[i].ID < kept[j].ID
	})
	for i, v := range kept {
		if i == worstLimit {
			break
		}
		out.Worst = append(out.Worst, findingBrief{
			ID: v.ID, Package: v.Package, Version: v.Version, Severity: v.Severity, FixedIn: v.FixedIn,
		})
	}

	return writeJSON(os.Stdout, out)
}
