// Package main implements the imgscan CLI: a thin client over a container
// image registry metadata API — tag listings, image details, and scan
// summaries.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"

	"github.com/latiotech/insecure-kubernetes-deployments/insecure-go/pkg/registry"
)

const (
	exitSuccess = 0
	exitUsage   = 1
	exitAuth    = 2
	exitRuntime = 3
)

type subcommand func(ctx context.Context, client *registry.Client, logger *slog.Logger, args []string) error

var subcommands = map[string]subcommand{
	"tags":     runTags,
	"describe": runDescribe,
	"scan":     runScan,
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(exitUsage)
	}

	cmdName := os.Args[1]
	cmd, ok := subcommands[cmdName]
	if !ok {
		fmt.Fprintf(os.Stderr, "unknown subcommand: %s\n\n", cmdName)
		printUsage()
		os.Exit(exitUsage)
	}

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))

	// Skip auth resolution when the user is only asking for help. The
	// subcommand's flag.Parse returns flag.ErrHelp before touching the
	// client, so we can pass nil safely.
	var client *registry.Client
	if !isHelpArg(os.Args[2:]) {
		token, err := resolveToken(logger)
		if err != nil {
			logger.Error("failed to obtain registry token", "error", err)
			os.Exit(exitAuth)
		}
		client = registry.NewClient(registry.BaseURL(), token, logger)
	}

	err := cmd(context.Background(), client, logger, os.Args[2:])
	switch {
	case err == nil:
		return
	case errors.Is(err, flag.ErrHelp):
		os.Exit(exitSuccess)
	default:
		logger.Error("subcommand failed", "cmd", cmdName, "error", err)
		os.Exit(exitRuntime)
	}
}

// isHelpArg returns true if args contains a standalone -h / -help / --help
// token — matching the forms flag.FlagSet recognises as help requests.
func isHelpArg(args []string) bool {
	for _, a := range args {
		switch a {
		case "-h", "-help", "--help":
			return true
		}
	}
	return false
}

// resolveToken reads the registry bearer token from the environment. An empty
// token is allowed for anonymous registries, but we warn so that 401s from the
// API are easier to explain.
func resolveToken(logger *slog.Logger) (string, error) {
	if t := strings.TrimSpace(os.Getenv("REGISTRY_TOKEN")); t != "" {
		return t, nil
	}
	if os.Getenv("REGISTRY_ANONYMOUS") == "1" {
		logger.Info("REGISTRY_TOKEN not set, continuing anonymously")
		return "", nil
	}
	return "", fmt.Errorf("REGISTRY_TOKEN not set (set REGISTRY_ANONYMOUS=1 for public registries)")
}

// writeJSON marshals v as indented JSON with a trailing newline.
func writeJSON(w io.Writer, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("encoding JSON: %w", err)
	}
	_, err = fmt.Fprintln(w, string(b))
	return err
}

func printUsage() {
	fmt.Fprint(os.Stderr, `usage: imgscan <subcommand> [flags]

  tags --repo <NAME> [--limit <N>]
      List the most recent tags for a repository.

  describe --image <NAME:TAG>
      Digest, size, platform and push time for a single image.

  scan --image <NAME:TAG> [--min-severity <LEVEL>]
      Vulnerability counts per severity for a single image.

Environment:
  REGISTRY_URL        API base URL (default https://registry.example.com/api/v1)
  REGISTRY_TOKEN      Bearer token
  REGISTRY_ANONYMOUS  Set to 1 to allow unauthenticated requests

Run "imgscan <subcommand> -h" for subcommand-specific flags.
`)
}
