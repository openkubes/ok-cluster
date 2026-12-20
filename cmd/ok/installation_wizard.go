package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
)

func promptInstallation(ctx context.Context, stdin io.Reader, stdout io.Writer) (installationProfile, error) {
	return promptInstallationWithDraft(ctx, stdin, stdout, installationProfile{}, func(installationProfile) error { return nil })
}

func promptInstallationWithDraft(ctx context.Context, stdin io.Reader, stdout io.Writer, p installationProfile,
	save func(installationProfile) error) (installationProfile, error) {
	p.Format, p.Release, p.DevelopmentRuntime = installationFormat, "", ""
	collector := p.Collector
	if collector == nil {
		collector = &installationCollector{}
	}
	localAudit := collector.SSHHost == "localhost"
	in := newLineReader(stdin)
	if p.InventorySHA256 == "" {
		fmt.Fprintln(stdout, "Prepare an OpenKubes installation with one management host, one control-plane host and one worker.")
	} else {
		fmt.Fprintln(stdout, "The selected workload name must match an assignment in hosts.yaml.")
	}
	fmt.Fprintln(stdout, "Use root SSH access and ED25519 SHA-256 fingerprints verified through a host console or administrator.")
	if p.Collector == nil {
		fmt.Fprintln(stdout, "Kubernetes API audit logs stay on the audited hosts. Use --audit-collector for independent off-host archiving.")
	} else if !localAudit {
		fmt.Fprintln(stdout, "The audit collector needs a reachable Linux host with a persistent archive directory.")
	}
	for _, field := range []struct {
		prompt, fallback string
		value            *string
		fromInventory    bool
	}{
		{"Cluster name", "openkubes", &p.Name, false},
		{"Management API bind IPv4 address", "", &p.Management.APIAddress, false},
		{"Management SSH address", "@management-api", &p.Management.SSHHost, false},
		{"Management SSH fingerprint", "", &p.Management.Fingerprint, false},
		{"Control-plane Linux hostname", "", &p.ControlPlane.Hostname, true},
		{"Control-plane IPv4 address", "", &p.ControlPlane.Address, true},
		{"Control-plane SSH fingerprint", "", &p.ControlPlane.Fingerprint, true},
		{"Worker Linux hostname", "", &p.Worker.Hostname, true},
		{"Worker IPv4 address", "", &p.Worker.Address, true},
		{"Worker SSH fingerprint", "", &p.Worker.Fingerprint, true},
		{"Audit collector SSH address", "", &collector.SSHHost, false},
		{"Audit collector SSH fingerprint", "", &collector.Fingerprint, false},
		{"Audit archive directory", "/srv/okx-audit", &collector.Path, false},
	} {
		if p.InventorySHA256 != "" && field.fromInventory {
			continue
		}
		if p.Collector == nil && (field.value == &collector.SSHHost ||
			field.value == &collector.Fingerprint || field.value == &collector.Path) {
			continue
		}
		if localAudit && field.value == &collector.SSHHost {
			fmt.Fprintln(stdout, "Audit will be archived on this Linux operator host under /srv/okx-audit. Root SSH to localhost is required.")
			continue
		}
		if localAudit && field.value == &collector.Path {
			continue
		}
		fallback := field.fallback
		if *field.value != "" {
			fallback = *field.value
		} else if fallback == "@management-api" {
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
		if err := save(p); err != nil {
			return p, err
		}
	}
	if p.InventorySHA256 == "" {
		rebootDefault := "no"
		if p.ControlPlane.Reboot && p.Worker.Reboot {
			rebootDefault = "yes"
		}
		fmt.Fprintf(stdout, "Allow OKLab to request a reboot of the two unused workload hosts if required? [%s]: ", rebootDefault)
		answer, err := in.read(ctx)
		if err != nil {
			return p, err
		}
		reboot := strings.TrimSpace(answer)
		if reboot == "" {
			reboot = rebootDefault
		}
		switch reboot {
		case "yes", "no":
			p.ControlPlane.Reboot, p.Worker.Reboot = reboot == "yes", reboot == "yes"
		default:
			return p, errors.New("answer yes or no to the reboot question")
		}
		if err := save(p); err != nil {
			return p, err
		}
	}
	// This is the only retirement policy supported by the guided installer.
	// The actual destructive operation still presents and approves that policy.
	p.DestroyWithoutBackup = true
	fmt.Fprintln(stdout, "This installation uses teardown without a recovery backup. Review and approve it separately with ok down.")
	if err := validateInstallation(p); err != nil {
		return p, err
	}
	audit := "retained on audited hosts"
	if p.Collector != nil {
		audit = p.Collector.SSHHost
	}
	if p.InventorySHA256 != "" {
		fmt.Fprintf(stdout, "Cluster %s · management %s · hosts.yaml %s · audit %s\n",
			p.Name, p.Management.SSHHost, p.InventorySHA256, audit)
	} else {
		fmt.Fprintf(stdout, "Cluster %s · management %s · control plane %s · worker %s · audit %s\n",
			p.Name, p.Management.SSHHost, p.ControlPlane.Address, p.Worker.Address, audit)
	}
	return p, nil
}
