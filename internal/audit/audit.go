// Package audit writes an invocation trail with credentials masked.
package audit

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/jessonzzz/ldapctl/internal/securefile"
)

// redacted replaces secret values in the recorded command line.
const redacted = "<redacted>"

var secretFlags = map[string]struct{}{
	"-w":          {},
	"--bind-pass": {},
	"-p":          {},
	"--password":  {},
}

// Logger records every invocation that touches the directory.
type Logger struct {
	file *os.File
	log  *slog.Logger
}

// Open appends to path. An empty path logs to stderr only.
func Open(path string) (*Logger, error) {
	if path == "" {
		return &Logger{log: slog.New(slog.NewTextHandler(os.Stderr, nil))}, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("create log directory: %w", err)
	}
	f, err := securefile.Append(path)
	if err != nil {
		return nil, fmt.Errorf("open log %s: %w", path, err)
	}
	return &Logger{
		file: f,
		log:  slog.New(slog.NewTextHandler(f, &slog.HandlerOptions{Level: slog.LevelInfo})),
	}, nil
}

// Command records an invocation with secret values replaced.
func (l *Logger) Command(args []string) {
	l.log.Info("invoke", "argv", strings.Join(Mask(args), " "))
}

// Event records a mutation with structured attributes.
func (l *Logger) Event(action string, attrs ...any) {
	l.log.Info(action, attrs...)
}

// Close flushes and closes the log file.
func (l *Logger) Close() error {
	if l.file == nil {
		return nil
	}
	return l.file.Close()
}

// Writer returns the destination, useful for tests.
func (l *Logger) Writer() io.Writer {
	if l.file != nil {
		return l.file
	}
	return os.Stderr
}

// Mask replaces the value that follows any secret-bearing flag.
func Mask(args []string) []string {
	out := append([]string(nil), args...)
	for i := 0; i < len(out); i++ {
		arg := out[i]

		if name, _, hasValue := strings.Cut(arg, "="); hasValue {
			if _, ok := secretFlags[name]; ok {
				out[i] = name + "=" + redacted
			}
			continue
		}
		if _, ok := secretFlags[arg]; ok {
			if i+1 < len(out) {
				out[i+1] = redacted
				i++
			}
			continue
		}
		if len(arg) > 2 && arg[0] == '-' && arg[1] != '-' {
			if _, ok := secretFlags[arg[:2]]; ok {
				out[i] = arg[:2] + redacted
			}
		}
	}
	return out
}
