package main

import (
	"context"
	"errors"
	"io"
	"log/slog"

	"qits.wohlben.eu/qits-integrations-golib/telemetry"
)

// newLogger writes INFO+ records to stderr and (when OTLP telemetry is active)
// to qits-observability under the given logger name as well.
func newLogger(name string, exporting bool, out io.Writer) *slog.Logger {
	text := slog.NewTextHandler(out, &slog.HandlerOptions{Level: slog.LevelInfo})
	if !exporting {
		return slog.New(text)
	}
	otelHandler := telemetry.Logger(name).Handler()
	return slog.New(fanoutHandler{handlers: []slog.Handler{text, otelHandler}})
}

type fanoutHandler struct {
	handlers []slog.Handler
}

func (f fanoutHandler) Enabled(ctx context.Context, lvl slog.Level) bool {
	for _, h := range f.handlers {
		if h.Enabled(ctx, lvl) {
			return true
		}
	}
	return false
}

func (f fanoutHandler) Handle(ctx context.Context, r slog.Record) error {
	var errs []error
	for _, h := range f.handlers {
		if h.Enabled(ctx, r.Level) {
			if err := h.Handle(ctx, r.Clone()); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

func (f fanoutHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	next := make([]slog.Handler, len(f.handlers))
	for i, h := range f.handlers {
		next[i] = h.WithAttrs(attrs)
	}
	return fanoutHandler{handlers: next}
}

func (f fanoutHandler) WithGroup(name string) slog.Handler {
	next := make([]slog.Handler, len(f.handlers))
	for i, h := range f.handlers {
		next[i] = h.WithGroup(name)
	}
	return fanoutHandler{handlers: next}
}
