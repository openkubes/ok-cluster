//go:build darwin || linux

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

func trustedInstallationParents(dir string) error {
	var paths []string
	for path := dir; path != filepath.Dir(path); path = filepath.Dir(path) {
		paths = append(paths, path)
	}
	for i := len(paths) - 1; i >= 0; i-- {
		info, err := os.Lstat(paths[i])
		if errors.Is(err, os.ErrNotExist) {
			break
		}
		if err != nil {
			return err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !info.IsDir() || stat.Uid != 0 && stat.Uid != uint32(os.Getuid()) ||
			info.Mode().Perm()&0o022 != 0 && info.Mode()&os.ModeSticky == 0 {
			return fmt.Errorf("unsafe installation path %s", paths[i])
		}
		if i == 0 && (stat.Uid != uint32(os.Getuid()) || !privateConfigMode(info)) {
			return fmt.Errorf("installation directory %s must be private and owned by the operator", dir)
		}
	}
	return nil
}

func lockInstallation(dir string) (func(), error) {
	file, err := os.OpenFile(filepath.Join(dir, ".lock"), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || !privateConfigMode(info) {
		file.Close()
		return nil, errors.New("the installation lock is not a private regular file")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Getuid()) || stat.Nlink != 1 {
		file.Close()
		return nil, errors.New("the installation lock is not owned by this operator")
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		file.Close()
		return nil, fmt.Errorf("cannot lock the local installation (another command may be running): %w", err)
	}
	return func() { file.Close() }, nil
}
