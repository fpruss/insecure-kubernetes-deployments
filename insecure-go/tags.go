package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"

	"github.com/latiotech/insecure-kubernetes-deployments/insecure-go/pkg/registry"
)

type tagsOutput struct {
	Repository string      `json:"repository"`
	Count      int         `json:"count"`
	Tags       []tagRecord `json:"tags"`
}

type tagRecord struct {
	Name    string  `json:"name"`
	Digest  string  `json:"digest"`
	Pushed  string  `json:"pushed_at"`
	SizeMiB float64 `json:"size_mib"`
}

func runTags(ctx context.Context, client *registry.Client, logger *slog.Logger, args []string) error {
	fs := flag.NewFlagSet("tags", flag.ContinueOnError)
	repo := fs.String("repo", "", "Repository name (e.g. library/nginx) — required")
	limit := fs.Int("limit", 20, "Maximum number of tags to return")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *repo == "" {
		return fmt.Errorf("--repo is required")
	}

	logger.Debug("listing tags", "repo", *repo, "limit", *limit)
	tags, err := client.ListTags(ctx, *repo, *limit)
	if err != nil {
		return err
	}

	out := tagsOutput{Repository: *repo, Count: len(tags), Tags: make([]tagRecord, 0, len(tags))}
	for _, t := range tags {
		out.Tags = append(out.Tags, tagRecord{
			Name:    t.Name,
			Digest:  t.Digest,
			Pushed:  t.Pushed.Format("2006-01-02T15:04:05Z07:00"),
			SizeMiB: mib(t.SizeByte),
		})
	}
	return writeJSON(os.Stdout, out)
}
