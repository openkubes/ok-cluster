package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
)

func promptInstallation(ctx context.Context, stdin io.Reader, stdout io.Writer) (installationProfile, error) {
	p := installationProfile{Format: installationFormat, Collector: &installationCollector{}}
	in := newLineReader(stdin)
	fmt.Fprintln(stdout, "Prepare an OpenKubes installation with one management VM, one control-plane VM and one worker VM.")
	fmt.Fprintln(stdout, "Have root SSH access and the ED25519 SHA-256 fingerprints from each host's console or administrator.")
	for _, field := range []struct {
		prompt, fallback string
		value            *string
	}{
		{"Cluster name", "openkubes", &p.Name},
		{"Management API bind IPv4 address", "", &p.Management.APIAddress},
		{"Management SSH address", "@management-api", &p.Management.SSHHost},
		{"Management SSH fingerprint", "", &p.Management.Fingerprint},
		{"Control-plane Linux hostname", "", &p.ControlPlane.Hostname},
		{"Control-plane IPv4 address", "", &p.ControlPlane.Address},
		{"Control-plane SSH fingerprint", "", &p.ControlPlane.Fingerprint},
		{"Worker Linux hostname", "", &p.Worker.Hostname},
		{"Worker IPv4 address", "", &p.Worker.Address},
		{"Worker SSH fingerprint", "", &p.Worker.Fingerprint},
		{"Audit collector SSH address", "", &p.Collector.SSHHost},
		{"Audit collector SSH fingerprint", "", &p.Collector.Fingerprint},
		{"Audit archive directory", "/srv/okx-audit", &p.Collector.Path},
	} {
		fallback := field.fallback
		if fallback == "@management-api" {
			fallback = p.Management.APIAddress
		}
		if fallback != "" {
			fmt.Fprintf(stdout, "%s [%s]: ", field.prompt, fallback)
		} else {
			fmt.Fprintf(stdout, "%s: ", field.prompt)
		}
		answer, err := in.read(ctx)
		if err != nil {
			return p, err
		}
		*field.value = strings.TrimSpace(answer)
		if *field.value == "" {
			*field.value = fallback
		}
	}
	fmt.Fprint(stdout, "Allow OKLab to request a reboot of the two unused workload hosts if required? [no]: ")
	answer, err := in.read(ctx)
	if err != nil {
		return p, err
	}
	switch strings.TrimSpace(answer) {
	case "yes":
		p.ControlPlane.Reboot, p.Worker.Reboot = true, true
	case "", "no":
	default:
		return p, errors.New("answer yes or no to the reboot question")
	}
	fmt.Fprintln(stdout, "Teardown deletes the workload. This fresh installation uses the existing teardown plan that warns when there is no recovery backup.")
	fmt.Fprint(stdout, "Enable teardown without a recovery backup? Type yes to continue: ")
	answer, err = in.read(ctx)
	if err != nil {
		return p, err
	}
	p.DestroyWithoutBackup = strings.TrimSpace(answer) == "yes"
	if err := validateInstallation(p); err != nil {
		return p, err
	}
	fmt.Fprintf(stdout, "Cluster %s · management %s · control plane %s · worker %s · audit %s\n",
		p.Name, p.Management.SSHHost, p.ControlPlane.Address, p.Worker.Address, p.Collector.SSHHost)
	fmt.Fprint(stdout, "Type ok to save this configuration: ")
	answer, err = in.read(ctx)
	if err != nil {
		return p, err
	}
	if answer != "ok\n" {
		return p, errors.New("installation setup was declined")
	}
	return p, nil
}
