// Command api-exporter serves one tailnet's device state from the Tailscale
// API as Prometheus metrics (package apiexporter).
//
// It runs as an OAuth client that needs two read scopes,
// devices:core:read and devices:routes:read, and asks for no others. The
// client's credentials come from the environment and nowhere else:
//
//	TAILSCALE_OAUTH_CLIENT_ID      the client's ID
//	TAILSCALE_OAUTH_CLIENT_SECRET  its secret
//	TAILSCALE_TAILNET              the tailnet, "-" (the client's own) by default
//	LOG_LEVEL                      debug, info (default), warn or error
//
// Metrics are served on --listen-address at /metrics; /health/live and
// /health/ready are served on --probe-address, a listener of their own. Logs
// are JSON on stderr; nothing is written to stdout. SIGTERM drains both
// listeners and exits 0.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	tsclient "tailscale.com/client/tailscale/v2"

	"github.com/truvity/tailscale/pkg/apiexporter"
)

// version is stamped by the release (-X main.version=<tag>); a build without
// the stamp reports its module version, or the VCS revision.
var version string

const drainTimeout = 10 * time.Second

func main() {
	os.Exit(run())
}

func run() int {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: logLevel(os.Getenv("LOG_LEVEL"))}))

	fs := flag.NewFlagSet("api-exporter", flag.ContinueOnError)
	listen := fs.String("listen-address", ":9250", "address of the metrics listener (/metrics)")
	probes := fs.String("probe-address", ":9251", "address of the probe listener (/health/live, /health/ready)")
	timeout := fs.Duration("api-timeout", apiexporter.DefaultTimeout, "bound on one scrape's call to the Tailscale API")
	showVersion := fs.Bool("version", false, "print the version on stderr and exit")
	if err := fs.Parse(os.Args[1:]); err != nil {
		return 2
	}
	v := buildVersion()
	if *showVersion {
		fmt.Fprintln(os.Stderr, v)
		return 0
	}

	clientID := os.Getenv("TAILSCALE_OAUTH_CLIENT_ID")
	clientSecret := os.Getenv("TAILSCALE_OAUTH_CLIENT_SECRET")
	if clientID == "" || clientSecret == "" {
		logger.Error("TAILSCALE_OAUTH_CLIENT_ID and TAILSCALE_OAUTH_CLIENT_SECRET must both be set")
		return 2
	}
	tailnet := os.Getenv("TAILSCALE_TAILNET")
	if tailnet == "" {
		tailnet = "-"
	}

	client := &tsclient.Client{
		Tailnet:   tailnet,
		UserAgent: "tailscale-api-exporter/" + v,
		Auth: &tsclient.OAuth{
			ClientID:     clientID,
			ClientSecret: clientSecret,
			Scopes:       apiexporter.Scopes,
		},
	}

	registry := prometheus.NewRegistry()
	registry.MustRegister(
		apiexporter.NewCollector(apiexporter.NewLister(client), logger, *timeout),
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)

	metricsMux := http.NewServeMux()
	metricsMux.Handle("/metrics", promhttp.HandlerFor(registry, promhttp.HandlerOpts{ErrorLog: slog.NewLogLogger(logger.Handler(), slog.LevelError)}))
	probeMux := http.NewServeMux()
	ok := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }
	// Neither probe calls the API: a slow or refusing API must not restart
	// the pod, and the scrape already reports it (tailscale_api_exporter_up).
	probeMux.HandleFunc("/health/live", ok)
	probeMux.HandleFunc("/health/ready", ok)

	servers := []*http.Server{
		{Addr: *listen, Handler: metricsMux, ReadHeaderTimeout: 10 * time.Second},
		{Addr: *probes, Handler: probeMux, ReadHeaderTimeout: 10 * time.Second},
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	failed := make(chan error, len(servers))
	for _, s := range servers {
		go func(s *http.Server) {
			if err := s.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				failed <- fmt.Errorf("listener %s: %w", s.Addr, err)
			}
		}(s)
	}
	logger.Info("serving", slog.String("version", v), slog.String("metrics", *listen), slog.String("probes", *probes),
		slog.String("tailnet", tailnet), slog.String("scopes", strings.Join(apiexporter.Scopes, " ")))

	code := 0
	select {
	case <-ctx.Done():
		logger.Info("draining")
	case err := <-failed:
		logger.Error("a listener failed", slog.Any("error", err))
		code = 1
	}

	drainCtx, cancel := context.WithTimeout(context.Background(), drainTimeout)
	defer cancel()
	for _, s := range servers {
		if err := s.Shutdown(drainCtx); err != nil {
			logger.Error("drain", slog.String("listener", s.Addr), slog.Any("error", err))
			code = 1
		}
	}
	return code
}

func logLevel(s string) slog.Level {
	var l slog.Level
	if err := l.UnmarshalText([]byte(s)); err != nil {
		return slog.LevelInfo
	}
	return l
}

func buildVersion() string {
	if version != "" {
		return version
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	if info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	for _, s := range info.Settings {
		if s.Key == "vcs.revision" {
			return s.Value
		}
	}
	return "unknown"
}
