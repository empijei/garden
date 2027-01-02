// Command reporting-collector runs a standalone, hardened HTTP collector for
// W3C Reporting API v1 (application/reports+json) and legacy CSP reports.
package main

import (
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/empijei/garden/tools/internal/version"
	"github.com/empijei/garden/tools/reporting"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "version" {
		fmt.Println(version.String())
		return
	}
	var (
		addr           = flag.String("addr", "127.0.0.1:8088", "listen address")
		allowedOrigins = flag.String("allowed-origins", "", "comma-separated CORS allowed origins")
		maxBody        = flag.Int64("max-body", reporting.DefaultMaxBodyBytes, "max request body bytes")
		ratePerMin     = flag.Int("rate-per-min", 120, "max requests per IP per minute (0 disables)")
	)
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	var origins []string
	for _, o := range strings.Split(*allowedOrigins, ",") {
		o = strings.TrimSpace(o)
		if o != "" {
			origins = append(origins, o)
		}
	}

	cfg := reporting.Config{
		Sink:           reporting.NewSlogSink(logger),
		MaxBodyBytes:   *maxBody,
		AllowedOrigins: origins,
	}
	if *ratePerMin > 0 {
		cfg.RateLimiter = reporting.NewIPRateLimiter(*ratePerMin, time.Minute)
	}

	mux := http.NewServeMux()
	mux.Handle("/v1/security", reporting.NewHandler(cfg))

	srv := &http.Server{
		Addr:              *addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    32 << 10,
	}
	logger.Info("starting reporting-collector", slog.String("addr", *addr))
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		logger.Error("server exited", slog.String("err", err.Error()))
		os.Exit(1)
	}
}
