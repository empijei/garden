// Package reporting provides a standalone, zero-dependency HTTP collector
// endpoint for web security reports emitted during *-Report-Only and enforced
// rollouts (W3C Reporting API v1 application/reports+json and legacy
// application/csp-report payloads).
package reporting

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultMaxBodyBytes caps incoming report payload size (64 KiB).
	DefaultMaxBodyBytes int64 = 64 << 10
	// DefaultMaxReportsPerBatch caps how many reports a single batch may carry.
	DefaultMaxReportsPerBatch = 50
)

// Report is the normalized representation of a browser security violation report.
type Report struct {
	Type               string    `json:"type"`
	Age                int64     `json:"age,omitempty"`
	URL                string    `json:"url,omitempty"`
	UserAgent          string    `json:"user_agent,omitempty"`
	EffectiveDirective string    `json:"effective_directive,omitempty"`
	BlockedURL         string    `json:"blocked_url,omitempty"`
	Disposition        string    `json:"disposition,omitempty"`
	StatusCode         int       `json:"status_code,omitempty"`
	Sample             string    `json:"sample,omitempty"`
	RawBody            string    `json:"raw_body,omitempty"`
	ReceivedAt         time.Time `json:"received_at"`
}

// Sink receives batches of validated, sanitized security reports.
type Sink interface {
	HandleReports(ctx context.Context, reports []Report) error
}

// SlogSink emits structured, control-char-sanitized reports via log/slog.
type SlogSink struct {
	logger *slog.Logger
}

// NewSlogSink returns a Sink writing reports through logger.
func NewSlogSink(logger *slog.Logger) *SlogSink {
	if logger == nil {
		logger = slog.Default()
	}
	return &SlogSink{logger: logger}
}

func (s *SlogSink) HandleReports(ctx context.Context, reports []Report) error {
	for _, r := range reports {
		s.logger.WarnContext(ctx, "web security report",
			slog.String("type", r.Type),
			slog.String("url", r.URL),
			slog.String("effective_directive", r.EffectiveDirective),
			slog.String("blocked_url", r.BlockedURL),
			slog.String("disposition", r.Disposition),
			slog.Int("status_code", r.StatusCode),
			slog.String("sample", r.Sample),
		)
	}
	return nil
}

// SummaryKey aggregates violation counts by type, directive, and blocked origin.
type SummaryKey struct {
	Type               string `json:"type"`
	EffectiveDirective string `json:"effective_directive"`
	BlockedOrigin      string `json:"blocked_origin"`
}

// MemorySink stores up to maxEntries recent reports in memory and provides
// Summary() aggregation for Report-Only rollout triage.
type MemorySink struct {
	mu         sync.Mutex
	maxEntries int
	reports    []Report
}

// NewMemorySink returns a bounded thread-safe MemorySink.
func NewMemorySink(maxEntries int) *MemorySink {
	if maxEntries <= 0 {
		maxEntries = 1000
	}
	return &MemorySink{maxEntries: maxEntries}
}

func (m *MemorySink) HandleReports(_ context.Context, reports []Report) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range reports {
		if len(m.reports) >= m.maxEntries {
			copy(m.reports, m.reports[1:])
			m.reports[len(m.reports)-1] = r
		} else {
			m.reports = append(m.reports, r)
		}
	}
	return nil
}

// Reports returns a snapshot copy of retained reports.
func (m *MemorySink) Reports() []Report {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Report, len(m.reports))
	copy(out, m.reports)
	return out
}

// SummaryEntry pairs a SummaryKey with its observed occurrence count.
type SummaryEntry struct {
	SummaryKey
	Count int `json:"count"`
}

// Summary returns aggregated violation counts sorted by count descending.
func (m *MemorySink) Summary() []SummaryEntry {
	m.mu.Lock()
	defer m.mu.Unlock()
	counts := map[SummaryKey]int{}
	for _, r := range m.reports {
		k := SummaryKey{
			Type:               r.Type,
			EffectiveDirective: r.EffectiveDirective,
			BlockedOrigin:      extractOrigin(r.BlockedURL),
		}
		counts[k]++
	}
	out := make([]SummaryEntry, 0, len(counts))
	for k, c := range counts {
		out = append(out, SummaryEntry{SummaryKey: k, Count: c})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		if out[i].Type != out[j].Type {
			return out[i].Type < out[j].Type
		}
		if out[i].EffectiveDirective != out[j].EffectiveDirective {
			return out[i].EffectiveDirective < out[j].EffectiveDirective
		}
		return out[i].BlockedOrigin < out[j].BlockedOrigin
	})
	return out
}

func extractOrigin(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return raw
	}
	return u.Scheme + "://" + u.Host
}

// Config configures a Collector handler.
type Config struct {
	Sink            Sink
	MaxBodyBytes    int64
	MaxReports      int
	AllowedOrigins  []string
}

// NewHandler builds a hardened http.Handler ingesting Reporting API v1
// (application/reports+json) and legacy CSP (application/csp-report) reports.
func NewHandler(cfg Config) http.Handler {
	sink := cfg.Sink
	if sink == nil {
		sink = NewSlogSink(nil)
	}
	maxBody := cfg.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = DefaultMaxBodyBytes
	}
	maxReports := cfg.MaxReports
	if maxReports <= 0 {
		maxReports = DefaultMaxReportsPerBatch
	}
	allowedOrigins := map[string]bool{}
	for _, o := range cfg.AllowedOrigins {
		allowedOrigins[o] = true
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cache-Control", "no-store")

		if origin := r.Header.Get("Origin"); origin != "" && allowedOrigins[origin] {
			h.Set("Access-Control-Allow-Origin", origin)
			h.Set("Vary", "Origin")
		}

		if r.Method == http.MethodOptions && len(allowedOrigins) > 0 {
			h.Set("Access-Control-Allow-Methods", "POST, OPTIONS")
			h.Set("Access-Control-Allow-Headers", "Content-Type")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method != http.MethodPost {
			h.Set("Allow", "POST")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil {
			http.Error(w, "invalid content type", http.StatusUnsupportedMediaType)
			return
		}
		if mediaType != "application/reports+json" && mediaType != "application/csp-report" && mediaType != "application/json" {
			http.Error(w, "unsupported media type", http.StatusUnsupportedMediaType)
			return
		}

		limited := http.MaxBytesReader(w, r.Body, maxBody)
		body, err := io.ReadAll(limited)
		if err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				http.Error(w, "report payload too large", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "failed to read report body", http.StatusBadRequest)
			return
		}

		now := time.Now().UTC()
		var reports []Report
		switch mediaType {
		case "application/reports+json":
			reports, err = parseReportingAPIv1(body, maxReports, now)
		case "application/csp-report", "application/json":
			reports, err = parseLegacyCSP(body, now)
		}
		if err != nil {
			http.Error(w, "invalid report payload", http.StatusBadRequest)
			return
		}

		if err := sink.HandleReports(r.Context(), reports); err != nil {
			http.Error(w, "failed to record reports", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
}

type reportingAPIEnvelope struct {
	Type      string          `json:"type"`
	Age       int64           `json:"age"`
	URL       string          `json:"url"`
	UserAgent string          `json:"user_agent"`
	Body      json.RawMessage `json:"body"`
}

type reportingAPIBody struct {
	EffectiveDirective string `json:"effectiveDirective"`
	BlockedURL         string `json:"blockedURL"`
	Disposition        string `json:"disposition"`
	StatusCode         int    `json:"statusCode"`
	Sample             string `json:"sample"`
}

func parseReportingAPIv1(data []byte, maxReports int, now time.Time) ([]Report, error) {
	var envs []reportingAPIEnvelope
	if err := json.Unmarshal(data, &envs); err != nil {
		return nil, err
	}
	if len(envs) > maxReports {
		envs = envs[:maxReports]
	}
	out := make([]Report, 0, len(envs))
	for _, env := range envs {
		var body reportingAPIBody
		_ = json.Unmarshal(env.Body, &body)
		out = append(out, Report{
			Type:               scrub(env.Type),
			Age:                env.Age,
			URL:                scrub(env.URL),
			UserAgent:          scrub(env.UserAgent),
			EffectiveDirective: scrub(body.EffectiveDirective),
			BlockedURL:         scrub(body.BlockedURL),
			Disposition:        scrub(body.Disposition),
			StatusCode:         body.StatusCode,
			Sample:             scrub(body.Sample),
			RawBody:            scrub(string(env.Body)),
			ReceivedAt:         now,
		})
	}
	return out, nil
}

type legacyCSPEnvelope struct {
	CSPReport struct {
		DocumentURI        string `json:"document-uri"`
		EffectiveDirective string `json:"effective-directive"`
		ViolatedDirective  string `json:"violated-directive"`
		BlockedURI         string `json:"blocked-uri"`
		Disposition        string `json:"disposition"`
		StatusCode         int    `json:"status-code"`
		ScriptSample       string `json:"script-sample"`
	} `json:"csp-report"`
}

func parseLegacyCSP(data []byte, now time.Time) ([]Report, error) {
	var env legacyCSPEnvelope
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, err
	}
	r := env.CSPReport
	if r.DocumentURI == "" && r.EffectiveDirective == "" && r.ViolatedDirective == "" && r.BlockedURI == "" {
		return nil, errors.New("empty csp-report")
	}
	dir := r.EffectiveDirective
	if dir == "" {
		dir = r.ViolatedDirective
	}
	return []Report{{
		Type:               "csp-violation",
		URL:                scrub(r.DocumentURI),
		EffectiveDirective: scrub(dir),
		BlockedURL:         scrub(r.BlockedURI),
		Disposition:        scrub(r.Disposition),
		StatusCode:         r.StatusCode,
		Sample:             scrub(r.ScriptSample),
		RawBody:            scrub(string(data)),
		ReceivedAt:         now,
	}}, nil
}

func scrub(s string) string {
	const maxFieldLen = 1024
	if len(s) > maxFieldLen {
		s = s[:maxFieldLen]
	}
	var b strings.Builder
	needs := false
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			needs = true
			break
		}
	}
	if !needs {
		return s
	}
	b.Grow(len(s) + 8)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\n' {
			b.WriteString(`\n`)
		} else if c == '\r' {
			b.WriteString(`\r`)
		} else if c == '\t' {
			b.WriteString(`\t`)
		} else if c == 0x1b {
			b.WriteString(`\x1b`)
		} else if c < 0x20 || c == 0x7f {
			b.WriteString(`\x`)
			h := strconv.FormatUint(uint64(c), 16)
			if len(h) == 1 {
				b.WriteByte('0')
			}
			b.WriteString(h)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}
