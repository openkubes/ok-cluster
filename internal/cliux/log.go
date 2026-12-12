package cliux

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Log is the complete technical log of one command run. It is private to the
// user (directory 0700, file 0600) and is never printed, only its location.
type Log struct {
	Path string
	file *os.File
	mu   sync.Mutex
}

// LogDir is $XDG_STATE_HOME/ok/logs, else ~/.local/state/ok/logs (the CLI's
// existing lifecycle state lives under ~/.local/state/ok).
func LogDir(getenv func(string) string) (string, error) {
	base := getenv("XDG_STATE_HOME")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		base = filepath.Join(home, ".local", "state")
	}
	if !filepath.IsAbs(base) {
		return "", fmt.Errorf("XDG_STATE_HOME must be absolute")
	}
	return filepath.Join(base, "ok", "logs"), nil
}

var logName = regexp.MustCompile(`[^a-z0-9-]+`)

// OpenLog creates a new technical log for command in dir.
func OpenLog(dir, command string, now time.Time) (*Log, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, err
	}
	name := now.UTC().Format("20060102T150405Z") + "-" + strings.Trim(logName.ReplaceAllString(strings.ToLower(command), "-"), "-")
	f, err := os.CreateTemp(dir, name+".*.log")
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return nil, err
	}
	return &Log{Path: f.Name(), file: f}, nil
}

func (l *Log) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.file.Write(p)
}

// Note records a line from the CLI itself (not from the lifecycle engine).
func (l *Log) Note(format string, args ...any) {
	fmt.Fprintf(l, "# ok: "+format+"\n", args...)
}

func (l *Log) Close() error { return l.file.Close() }

// Gate watches lifecycle output for the engine's safety stops. OKLab reports a
// refused gate as a line starting with "STOP:" (exit status non-zero); such a
// failure is reported as [STOP] instead of [FAIL]. It only classifies, it
// never turns a failure into success.
type Gate struct {
	mu      sync.Mutex
	partial []byte
	stopped string
}

func (g *Gate) Write(p []byte) (int, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.partial = append(g.partial, p...)
	for {
		i := bytes.IndexByte(g.partial, '\n')
		if i < 0 {
			break
		}
		g.line(string(g.partial[:i]))
		g.partial = g.partial[i+1:]
	}
	return len(p), nil
}

func (g *Gate) line(s string) {
	s = strings.TrimSpace(strings.TrimRight(s, "\r"))
	if strings.HasPrefix(s, "STOP:") {
		g.stopped = strings.TrimSpace(strings.TrimPrefix(s, "STOP:"))
	}
}

// Stopped returns the last STOP reason seen, if any.
func (g *Gate) Stopped() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.partial) > 0 {
		g.line(string(g.partial))
		g.partial = nil
	}
	return g.stopped
}

// Outputs returns where a lifecycle child's stdout and stderr go: always into
// the technical log and the gate; to the terminal too, because the engine
// writes its plans and typed confirmations there. In JSON mode the child's
// output goes to stderr so stdout stays machine-readable.
func Outputs(r *Renderer, log *Log, gate *Gate, stdout, stderr io.Writer) (io.Writer, io.Writer) {
	terminalOut := stdout
	if r.JSON() {
		terminalOut = stderr
	}
	return io.MultiWriter(terminalOut, log, gate), io.MultiWriter(stderr, log, gate)
}

// Tail returns up to n last lines of the technical log (for --debug excerpts).
func (l *Log) Tail(n int) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	data, err := os.ReadFile(l.Path)
	if err != nil {
		return nil
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return lines
}
