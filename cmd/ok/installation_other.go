//go:build !darwin && !linux

package main

import "errors"

func trustedInstallationParents(string) error {
	return errors.New("OpenKubes installation requires macOS or Linux")
}

func lockInstallation(string) (func(), error) {
	return nil, errors.New("OpenKubes installation requires macOS or Linux")
}
