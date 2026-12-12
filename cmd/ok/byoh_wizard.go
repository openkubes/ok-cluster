package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/openkubes/ok-cluster/internal/installerrelease"
)

// The ok init wizard asks only what this workspace needs, offers validated
// defaults and ends in the same non-interactive path as
// ok init --release … --workspace … [--management …]. It changes no
// infrastructure, never overwrites an existing workspace and never authorizes
// anything: administrator binding and Day-0 stay separate operator steps.

// installedReleases lists the releases installed for this platform.
func installedReleases() []string {
	cache, err := installerrelease.DefaultCacheRoot()
	if err != nil {
		return nil
	}
	entries, err := os.ReadDir(cache)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		name := e.Name()
		if !e.IsDir() || !strings.HasPrefix(name, "sha256-") || !hexDigest.MatchString(strings.TrimPrefix(name, "sha256-")) {
			continue
		}
		if info, err := os.Stat(filepath.Join(cache, name, runtime.GOOS+"-"+runtime.GOARCH)); err == nil && info.IsDir() {
			out = append(out, "sha256:"+strings.TrimPrefix(name, "sha256-"))
		}
	}
	sort.Strings(out)
	return out
}

func emptyOrMissing(dir string) error {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(entries) != 0 {
		return fmt.Errorf("%s already exists and is not empty; choose a new directory", dir)
	}
	return nil
}

func cleanPath(p string) error {
	if !byohPath.MatchString(p) || filepath.Clean(p) != p {
		return fmt.Errorf("%q must be an absolute, clean path of letters, digits and . _ / -", p)
	}
	return nil
}

// lineReader delivers input lines while the caller can still be interrupted
// (Ctrl-C reaches the CLI as a cancelled context, W-1).
type lineReader struct {
	lines chan lineResult
}

type lineResult struct {
	line string
	err  error
}

func newLineReader(r io.Reader) *lineReader {
	in, lr := bufio.NewReader(r), &lineReader{lines: make(chan lineResult)}
	go func() {
		for {
			line, err := in.ReadString('\n')
			lr.lines <- lineResult{line, err}
			if err != nil {
				close(lr.lines)
				return
			}
		}
	}()
	return lr
}

var errWizardInterrupted = errors.New("ok init: interrupted; nothing was created")

func (lr *lineReader) read(ctx context.Context) (string, error) {
	select {
	case <-ctx.Done():
		return "", errWizardInterrupted
	case res, ok := <-lr.lines:
		if !ok {
			return "", io.EOF
		}
		return res.line, res.err
	}
}

func runByohWizard(ctx context.Context, stdin io.Reader, stdout, stderr io.Writer, start byohStarter) error {
	in := newLineReader(stdin)
	ask := func(question, def string, check func(string) error) (string, error) {
		for attempt := 0; attempt < 3; attempt++ {
			if def != "" {
				fmt.Fprintf(stdout, "%s [%s]: ", question, def)
			} else {
				fmt.Fprintf(stdout, "%s: ", question)
			}
			line, err := in.read(ctx)
			if errors.Is(err, errWizardInterrupted) {
				fmt.Fprintln(stdout)
				return "", err
			}
			answer := strings.TrimSpace(line)
			if answer == "" {
				answer = def
			}
			if answer != "" {
				if cerr := check(answer); cerr == nil {
					return answer, nil
				} else {
					fmt.Fprintln(stdout, "  "+cerr.Error())
				}
			}
			if err != nil {
				return "", errors.New("ok init: input ended; nothing was created")
			}
		}
		return "", errors.New("ok init: no valid answer; nothing was created")
	}
	cwd, _ := os.Getwd()
	fmt.Fprintln(stdout, "OpenKubes workspace setup. This only creates a local workspace; no infrastructure changes.")

	kind, err := ask("Workspace kind (management or workload)", "management", func(s string) error {
		if s != "management" && s != "workload" {
			return errors.New("answer management or workload")
		}
		return nil
	})
	if err != nil {
		return err
	}
	management, defaultRelease := "", ""
	if kind == "workload" {
		def := ""
		if cleanPath(filepath.Join(cwd, "management")) == nil {
			if r, _ := boundRelease(filepath.Join(cwd, "management")); r != "" {
				def = filepath.Join(cwd, "management")
			}
		}
		management, err = ask("Management workspace", def, func(s string) error {
			if err := cleanPath(s); err != nil {
				return err
			}
			r, err := boundRelease(s)
			if err != nil || r == "" {
				return fmt.Errorf("%s is not an initialized workspace", s)
			}
			if k, err := readWorkspaceKind(s); err != nil || k != "management" {
				return fmt.Errorf("%s is not a management workspace", s)
			}
			defaultRelease = r
			return nil
		})
		if err != nil {
			return err
		}
	}
	defWorkspace := ""
	if cleanPath(cwd) == nil {
		defWorkspace = filepath.Join(cwd, kind)
	}
	workspace, err := ask("Workspace directory", defWorkspace, func(s string) error {
		if err := cleanPath(s); err != nil {
			return err
		}
		if s == management {
			return errors.New("the workload needs its own directory")
		}
		return emptyOrMissing(s)
	})
	if err != nil {
		return err
	}
	releases := installedReleases()
	if defaultRelease == "" && len(releases) == 1 {
		defaultRelease = releases[0]
	}
	if len(releases) > 1 {
		fmt.Fprintln(stdout, "Installed releases:")
		for _, r := range releases {
			fmt.Fprintln(stdout, "  "+r)
		}
	}
	if len(releases) == 0 {
		return errors.New("ok init: no release is installed (ok installer pull …); nothing was created")
	}
	release, err := ask("Release", defaultRelease, func(s string) error {
		for _, r := range releases {
			if r == s {
				if kind == "workload" && defaultRelease != "" && s != defaultRelease {
					return fmt.Errorf("the management workspace uses %s", defaultRelease)
				}
				return nil
			}
		}
		return errors.New("not an installed release")
	})
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, "")
	fmt.Fprintln(stdout, "Workspace  "+workspace+" ("+kind+")")
	if management != "" {
		fmt.Fprintln(stdout, "Management "+management)
	}
	fmt.Fprintln(stdout, "Release    "+release)
	fmt.Fprint(stdout, "Create this workspace? Type ok to continue: ")
	line, err := in.read(ctx)
	if errors.Is(err, errWizardInterrupted) {
		fmt.Fprintln(stdout)
		return err
	}
	if strings.TrimRight(line, "\r\n") != "ok" {
		return errors.New("ok init: not confirmed; nothing was created")
	}
	args := []string{"--topology", "byoh", "--release", release, "--workspace", workspace}
	if management != "" {
		args = append(args, "--management", management)
	}
	// The wizard's reader may still be waiting on the terminal: give make init no
	// competing input. make init asks nothing; an unexpected question gets EOF.
	return runByohInitWith(args, strings.NewReader(""), stdout, stderr, start)
}

func isTerminalReader(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}
