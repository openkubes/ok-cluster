//go:build darwin || linux

package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestGuidedCancellationLetsMakeRecipeWriteResult(t *testing.T) {
	makePath, err := exec.LookPath("make")
	if err != nil {
		t.Skip("GNU Make is needed for the lifecycle signal test")
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("Python is needed for the lifecycle signal test")
	}
	dir := t.TempDir()
	script := `from pathlib import Path
import time
try:
    Path("started").touch()
    time.sleep(30)
except KeyboardInterrupt:
    time.sleep(11)  # exercise cleanup beyond the former 10-second cutoff
    Path("result.json").write_text('{"outcome":"interrupted"}')
    raise SystemExit(130)
`
	if err := os.WriteFile(filepath.Join(dir, "engine.py"), []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	rule := fmt.Sprintf("up:\n\t@exec %s engine.py\n", shellQuote(python))
	if err := os.WriteFile(filepath.Join(dir, "Makefile"), []byte(rule), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, makePath, "up")
	cmd.Dir = dir
	configureGuidedLifecycleProcess(cmd, true)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	deadline := time.Now().Add(4 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(dir, "started")); err == nil {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			<-done
			t.Fatal("engine simulation did not start")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	if err := <-done; err == nil {
		t.Fatal("cancelled recipe succeeded")
	}
	result, err := os.ReadFile(filepath.Join(dir, "result.json"))
	if err != nil || string(result) != `{"outcome":"interrupted"}` {
		t.Fatalf("the interrupted recipe could not close its own result: %v, %s", err, result)
	}
}
