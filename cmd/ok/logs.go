package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/openkubes/ok-cluster/internal/cliux"
)

// ok logs [--follow] [--lines N]: read-only view of the newest private technical
// log ($XDG_STATE_HOME/ok/logs). --follow keeps printing what is appended until
// Ctrl-C. Nothing is written; the log keeps its owner-only permissions.
func runLogs(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("ok logs", flag.ContinueOnError)
	flags.SetOutput(stderr)
	follow := flags.Bool("follow", false, "keep printing appended output until Ctrl-C")
	lines := flags.Int("lines", 50, "number of last lines to show first")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *lines < 0 {
		return errors.New("usage: ok logs [--follow] [--lines N]")
	}
	dir, err := cliux.LogDir(os.Getenv)
	if err != nil {
		return err
	}
	path, err := newestLog(dir)
	if err != nil {
		return err
	}
	fmt.Fprintln(stderr, "technical log: "+path)
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil {
		return err
	}
	stdout.Write(lastLines(data, *lines))
	if !*follow {
		return nil
	}
	buf := make([]byte, 32*1024)
	for {
		n, err := f.Read(buf)
		if n > 0 {
			stdout.Write(buf[:n])
			continue
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(300 * time.Millisecond):
		}
	}
}

// newestLog is the most recently modified *.log regular file in dir.
func newestLog(dir string) (string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", fmt.Errorf("no technical logs in %s", dir)
	}
	type candidate struct {
		path string
		mod  time.Time
	}
	var logs []candidate
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".log") {
			continue
		}
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		logs = append(logs, candidate{filepath.Join(dir, e.Name()), info.ModTime()})
	}
	if len(logs) == 0 {
		return "", fmt.Errorf("no technical logs in %s", dir)
	}
	sort.Slice(logs, func(i, j int) bool {
		if !logs[i].mod.Equal(logs[j].mod) {
			return logs[i].mod.After(logs[j].mod)
		}
		return logs[i].path > logs[j].path
	})
	return logs[0].path, nil
}

func lastLines(data []byte, n int) []byte {
	if n == 0 {
		return nil
	}
	end := len(data)
	for i, count := len(data)-1, 0; i >= 0; i-- {
		if data[i] == '\n' && i != len(data)-1 {
			count++
			if count == n {
				return data[i+1 : end]
			}
		}
	}
	return bytes.Clone(data)
}
