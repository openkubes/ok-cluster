package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/openkubes/ok-cluster/internal/installerrelease"
)

func prepareInstallationDirectory(dir, dev string) error {
	if dev != "" {
		existing := dir
		for {
			_, err := os.Lstat(existing)
			if err == nil {
				break
			}
			if !errors.Is(err, os.ErrNotExist) {
				return err
			}
			existing = filepath.Dir(existing)
		}
		if _, err := installerrelease.DevelopmentSession(dev, existing); err != nil {
			return err
		}
	}
	if err := trustedInstallationParents(dir); err != nil {
		return err
	}
	if err := ensurePrivateDirs(dir); err != nil {
		return err
	}
	return trustedInstallationParents(dir)
}

func publishInstallation(path string, profile installationProfile) error {
	current, err := readInstallation(path)
	if err == nil {
		if !sameInstallation(current, profile) {
			return errors.New("a different installation is already configured")
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return writeInstallationJSON(path, profile, false)
}

func writeInstallationJSON(path string, profile installationProfile, replace bool) error {
	var content bytes.Buffer
	if err := json.NewEncoder(&content).Encode(profile); err != nil {
		return err
	}
	return writeInstallationFile(path, content.Bytes(), replace)
}

func writeInstallationFile(path string, content []byte, replace bool) error {
	parent := filepath.Dir(path)
	tmp, err := os.CreateTemp(parent, ".profile-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if _, err := tmp.Write(content); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if replace {
		err = os.Rename(tmp.Name(), path)
	} else {
		err = os.Link(tmp.Name(), path)
	}
	if err != nil {
		return fmt.Errorf("publish installation configuration: %w", err)
	}
	directory, err := os.Open(parent)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}
