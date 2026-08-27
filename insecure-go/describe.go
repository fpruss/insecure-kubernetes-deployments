package main

import (
	"context"
	"flag"
	"log/slog"
	"os"

	"github.com/latiotech/insecure-kubernetes-deployments/insecure-go/pkg/registry"
)

type describeOutput struct {
	Repository string  `json:"repository"`
	Tag        string  `json:"tag"`
	Digest     string  `json:"digest"`
	Platform   string  `json:"platform"`
	SizeMiB    float64 `json:"size_mib"`
	Pushed     string  `json:"pushed_at"`
	AgeDays    int     `json:"age_days"`
}

func runDescribe(ctx context.Context, client *registry.Client, logger *slog.Logger, args []string) error {
	fs := flag.NewFlagSet("describe", flag.ContinueOnError)
	image := fs.String("image", "", "Image reference as repo:tag — required")
	if err := fs.Parse(args); err != nil {
		return err
	}
	repo, tag, err := parseImageRef(*image)
	if err != nil {
		return err
	}

	logger.Debug("describing image", "repo", repo, "tag", tag)
	img, err := client.GetImage(ctx, repo, tag)
	if err != nil {
		return err
	}

	return writeJSON(os.Stdout, describeOutput{
		Repository: img.Repository,
		Tag:        img.Tag,
		Digest:     img.Digest,
		Platform:   img.Platform,
		SizeMiB:    mib(img.SizeByte),
		Pushed:     img.Pushed.Format("2006-01-02T15:04:05Z07:00"),
		AgeDays:    ageDays(img.Pushed),
	})
}
