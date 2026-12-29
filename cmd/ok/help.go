package main

import (
	"context"
	"fmt"
	"io"
)

func isHelpArgument(argument string) bool {
	return argument == "help" || argument == "--help" || argument == "-h"
}

// byohUpArguments returns the arguments of ok up / ok help up and whether help
// was asked for, when they address a BYOH workspace: an explicit --workspace and
// running inside the workspace route the same way.
func byohUpArguments(arguments []string) (bool, bool) {
	var rest []string
	help := false
	switch {
	case len(arguments) >= 1 && arguments[0] == "up":
		rest = arguments[1:]
	case len(arguments) >= 2 && arguments[0] == "help" && arguments[1] == "up":
		rest, help = arguments[2:], true
	default:
		return false, false
	}
	var flags []string
	for _, a := range rest {
		if isHelpArgument(a) {
			help = true
			continue
		}
		flags = append(flags, a)
	}
	return routeByoh(flags), help
}

func writeByohUpHelp(output io.Writer) {
	fmt.Fprint(output, "Run the lifecycle of an OpenKubes BYOH workspace through its installed, verified release\n\n")
	fmt.Fprintln(output, byohUsage)
}

func routeHelp(arguments []string, stdout io.Writer) bool {
	if len(arguments) >= 2 && (arguments[0] == "help" || containsFlagHelp(arguments[1:])) {
		cmd := arguments
		if cmd[0] == "help" {
			cmd = cmd[1:]
		}
		if len(cmd) > 0 && cmd[0] == "upgrade" {
			fmt.Fprintln(stdout, "Usage:\n  ok upgrade check --cluster <name> --kubernetes-version vX.Y.Z\n  ok upgrade run --cluster <name> --kubernetes-version vX.Y.Z\n  ok upgrade status --cluster <name>\n  ok upgrade verify --cluster <name>\n  ok upgrade abandon --cluster <name>   (close a run before any version change)\n\nUse the selected installation context, or replace --cluster with --workspace <absolute-path>.")
			return true
		}
		if len(cmd) >= 2 && cmd[0] == "cluster" && cmd[1] == "add" {
			fmt.Fprintln(stdout, "Usage: ok cluster add [--inventory <file> --without-backup] <name>\nAdd a workload to the existing BYOH management cluster. The inventory flags require an authenticated DEV session. Repeat the command to continue an interrupted addition.")
			return true
		}
		if len(cmd) > 0 && !routeByoh(cmd[1:]) {
			switch cmd[0] {
			case "context":
				fmt.Fprintln(stdout, installationContextUsage)
				return true
			case "kubeconfig":
				fmt.Fprintln(stdout, "Usage: ok kubeconfig --cluster <name|management> [--output <path>]\nVerify and export access to a new private file.")
				return true
			case "status", "down", "recover", "up":
				if hasFlag(cmd[1:], "--cluster") || (cmd[0] != "up" && selectedInstallation(cmd[1:])) {
					fmt.Fprintf(stdout, "Usage: ok %s --cluster <name> [--verbose|--debug|--json]\nSelect a workload in the current BYOH installation. Status, teardown and recovery also accept management.\n", cmd[0])
					return true
				}
			}
		}
	}
	if len(arguments) >= 2 {
		if arguments[0] == "init" && isHelpArgument(arguments[1]) || arguments[0] == "help" && arguments[1] == "init" {
			fmt.Fprintln(stdout, installationUsage)
			return true
		}
		if arguments[0] == "help" || containsFlagHelp(arguments[1:]) {
			cmd, rest := arguments[0], arguments[1:]
			if cmd == "help" {
				cmd, rest = rest[0], rest[1:]
			}
			switch cmd {
			case "up", "status", "recover", "down":
				if selectedInstallation(rest) && !routeByoh(rest) {
					fmt.Fprintf(stdout, "Usage: ok %s [--cluster <name>] [--verbose|--debug|--json]\nUses the installation saved by ok init.\n", cmd)
					return true
				}
			}
		} else if arguments[0] == "up" && selectedInstallation(arguments[1:]) {
			return false
		}
	}
	if len(arguments) == 1 && arguments[0] == "up" && selectedInstallation(nil) && !routeByoh(nil) {
		return false
	}
	if byoh, help := byohUpArguments(arguments); byoh {
		if help {
			writeByohUpHelp(stdout)
		}
		return help // without help, ok up runs the workspace lifecycle
	}
	if len(arguments) == 1 && arguments[0] == "up" && !upStdinIsTerminal() ||
		len(arguments) >= 2 && arguments[0] == "up" && (arguments[1] == "--help" || arguments[1] == "-h") ||
		len(arguments) == 2 && arguments[0] == "help" && arguments[1] == "up" {
		writeOperatorUpHelp(stdout)
		return true
	}
	if len(arguments) == 0 || (len(arguments) == 1 && isHelpArgument(arguments[0])) {
		writeRootHelp(stdout)
		return true
	}
	helpPrefix := arguments[0] == "help"
	if helpPrefix {
		arguments = arguments[1:]
	}
	if len(arguments) >= 1 && arguments[0] == "config" &&
		(len(arguments) == 1 || len(arguments) == 2 && isHelpArgument(arguments[1]) ||
			len(arguments) >= 2 && (arguments[1] == "init" || arguments[1] == "show") && (helpPrefix || containsFlagHelp(arguments[2:]))) {
		writeConfigHelp(stdout)
		return true
	}
	if len(arguments) == 1 && arguments[0] == "local" ||
		len(arguments) == 2 && arguments[0] == "local" && isHelpArgument(arguments[1]) {
		writeLocalHelp(stdout)
		return true
	}
	if len(arguments) == 3 && arguments[0] == "local" && containsHelpArgument(arguments[2:]) {
		writeLocalCommandHelp(arguments[1], stdout)
		return true
	}
	if len(arguments) == 2 && arguments[0] == "local" && arguments[1] == "diagnose" ||
		len(arguments) == 3 && arguments[0] == "local" && arguments[1] == "diagnose" && isHelpArgument(arguments[2]) {
		writeLocalCommandHelp("diagnose", stdout)
		return true
	}
	if len(arguments) == 3 && arguments[0] == "local" && arguments[1] == "diagnose" && arguments[2] == "bootstrap" ||
		len(arguments) == 4 && arguments[0] == "local" && arguments[1] == "diagnose" && arguments[2] == "bootstrap" && containsHelpArgument(arguments[3:]) {
		writeLocalCommandHelp("diagnose bootstrap", stdout)
		return true
	}
	if len(arguments) == 1 && arguments[0] == "destroy" ||
		len(arguments) == 2 && arguments[0] == "destroy" && isHelpArgument(arguments[1]) {
		writeDestroyHelp(stdout)
		return true
	}
	if len(arguments) >= 2 && arguments[0] == "cluster" && arguments[1] == "destroy" &&
		(len(arguments) == 2 || containsFlagHelp(arguments[2:])) {
		writeDestroyClusterHelp(stdout)
		return true
	}
	if len(arguments) >= 2 && arguments[0] == "cluster" && arguments[1] == "plan" &&
		(len(arguments) == 2 || containsHelpArgument(arguments[2:])) {
		writeClusterPlanHelp(stdout)
		return true
	}
	if len(arguments) >= 2 && arguments[0] == "cluster" && arguments[1] == "provision" &&
		(len(arguments) == 2 || containsHelpArgument(arguments[2:])) {
		writeClusterProvisionHelp(stdout)
		return true
	}
	if len(arguments) == 1 && arguments[0] == "cluster" ||
		len(arguments) == 2 && arguments[0] == "cluster" && isHelpArgument(arguments[1]) {
		writeClusterHelp(stdout)
		return true
	}
	if len(arguments) == 1 && arguments[0] == "authority" ||
		len(arguments) == 2 && arguments[0] == "authority" && isHelpArgument(arguments[1]) {
		writeAuthorityHelp(stdout)
		return true
	}
	if len(arguments) == 2 && arguments[0] == "authority" && arguments[1] == "stage" ||
		len(arguments) == 3 && arguments[0] == "authority" && arguments[1] == "stage" && isHelpArgument(arguments[2]) {
		writeAuthorityStageHelp(stdout)
		return true
	}
	if len(arguments) == 1 && arguments[0] == "evidence" ||
		len(arguments) == 2 && arguments[0] == "evidence" && isHelpArgument(arguments[1]) {
		writeEvidenceHelp(stdout)
		return true
	}
	if len(arguments) == 2 && arguments[0] == "evidence" && arguments[1] == "observability" ||
		len(arguments) == 3 && arguments[0] == "evidence" && arguments[1] == "observability" && isHelpArgument(arguments[2]) {
		writeEvidenceObservabilityHelp(stdout)
		return true
	}
	if len(arguments) == 4 && arguments[0] == "cluster" && arguments[1] == "create" && arguments[2] == "requirements" && isHelpArgument(arguments[3]) {
		writeClusterCreateRequirementsHelp(stdout)
		return true
	}
	if len(arguments) >= 3 && arguments[0] == "cluster" && arguments[1] == "create" && arguments[2] == "network-suggest" && (helpPrefix || containsHelpArgument(arguments[3:])) {
		_ = runNetworkSuggest(context.Background(), []string{"--help"}, stdout, stdout)
		return true
	}
	if len(arguments) >= 3 && arguments[0] == "cluster" && arguments[1] == "create" &&
		(arguments[2] == "render" || arguments[2] == "bind" || arguments[2] == "cluster-template") && containsHelpArgument(arguments[3:]) {
		writeClusterIntentRenderHelp(stdout)
		return true
	}
	if len(arguments) == 4 && arguments[0] == "cluster" && arguments[1] == "create" && arguments[2] == "manifest-template" && isHelpArgument(arguments[3]) {
		writeClusterCreateManifestTemplateHelp(stdout)
		return true
	}
	if len(arguments) == 4 && arguments[0] == "cluster" && arguments[1] == "create" && arguments[2] == "plan-template" && isHelpArgument(arguments[3]) {
		writeClusterCreatePlanTemplateHelp(stdout)
		return true
	}
	if len(arguments) == 4 && arguments[0] == "cluster" && arguments[1] == "create" && arguments[2] == "scaffold" && isHelpArgument(arguments[3]) {
		writeClusterCreateScaffoldHelp(stdout)
		return true
	}
	if len(arguments) >= 2 && arguments[0] == "cluster" && arguments[1] == "create" &&
		(len(arguments) == 2 || containsHelpArgument(arguments[2:])) {
		writeClusterCreateHelp(stdout)
		return true
	}
	if len(arguments) == 2 && arguments[0] == "cluster" && arguments[1] == "stage" ||
		len(arguments) == 3 && arguments[0] == "cluster" && arguments[1] == "stage" && isHelpArgument(arguments[2]) {
		writeClusterStageHelp(stdout)
		return true
	}
	if len(arguments) == 2 && arguments[0] == "cluster" && arguments[1] == "dry-run" ||
		len(arguments) == 3 && arguments[0] == "cluster" && arguments[1] == "dry-run" && isHelpArgument(arguments[2]) {
		writeClusterDryRunHelp(stdout)
		return true
	}
	if len(arguments) == 3 && arguments[0] == "cluster" && arguments[1] == "stage" && arguments[2] == "run" ||
		len(arguments) == 4 && arguments[0] == "cluster" && arguments[1] == "stage" && arguments[2] == "run" && isHelpArgument(arguments[3]) {
		writeClusterStageRunHelp(stdout)
		return true
	}
	if len(arguments) == 4 && arguments[0] == "cluster" && arguments[1] == "stage" && arguments[2] == "run" && arguments[3] == "full" ||
		len(arguments) == 5 && arguments[0] == "cluster" && arguments[1] == "stage" && arguments[2] == "run" && arguments[3] == "full" && isHelpArgument(arguments[4]) {
		writeClusterStageRunFullHelp(stdout)
		return true
	}
	if len(arguments) == 3 && arguments[0] == "cluster" && arguments[1] == "stage" && arguments[2] == "observe" ||
		len(arguments) == 4 && arguments[0] == "cluster" && arguments[1] == "stage" && arguments[2] == "observe" && isHelpArgument(arguments[3]) {
		writeClusterStageObserveHelp(stdout)
		return true
	}
	if len(arguments) == 3 && arguments[0] == "cluster" && arguments[1] == "stage" && arguments[2] == "bind" ||
		len(arguments) == 4 && arguments[0] == "cluster" && arguments[1] == "stage" && arguments[2] == "bind" && isHelpArgument(arguments[3]) {
		writeClusterStageBindHelp(stdout)
		return true
	}
	if len(arguments) == 2 && arguments[0] == "version" && isHelpArgument(arguments[1]) {
		fmt.Fprint(stdout, "Usage: ok version\n\nPrint the CLI version and source revision.\n")
		return true
	}
	return false
}

func containsHelpArgument(arguments []string) bool {
	for _, argument := range arguments {
		if isHelpArgument(argument) {
			return true
		}
	}
	return false
}

func containsFlagHelp(arguments []string) bool {
	for _, argument := range arguments {
		if argument == "--help" || argument == "-h" {
			return true
		}
	}
	return false
}

func writeRootHelp(output io.Writer) {
	fmt.Fprint(output, `OpenKubes bounded cluster runner

Usage:
  ok <command> [flags]

Commands:
  cluster     Add a BYOH workload or run other cluster workflows
  init        Configure a BYOH installation and verify its runtime
  context     List and select saved installation contexts
  up          Install the configured cluster or run a Same-Plane workflow
  status      Inspect the configured BYOH installation or a named cluster
  kubeconfig  Export private management or workload access
  recover     Continue a recorded BYOH operation
  upgrade     Check, run or verify a direct protected Kubernetes upgrade
  down        Tear down the configured installation or a named workload
  preview     Experimental local-only authoring preview (no authority or mutation)
  destroy     Destroy a cluster created by ok up (ok destroy <name>)
  local       Manage the dedicated local kind + Console demo environment
  config      First-run setup: verify this bundle, save settings (no cluster contact)
  version     Print version and source revision
  authority   Expert commands for the bounded stage authority
  evidence    Expert commands for independent evidence collection

Run "ok <command> --help" for command-specific help.
`)
}

func writeOperatorUpHelp(output io.Writer) {
	fmt.Fprint(output, `Create a Same-Plane Talos/KubeVirt cluster with two typed confirmations

Usage:
  ok up                         choose, give or create a request (<ok config>/requests)
  ok up -f <cluster.yaml>       use a ClusterRequest (cli.openkubes.io/v1alpha1)

Flags:
  --management <kubeconfig>     management cluster; else TALOS_INFRA_KUBECONFIG,
                                else the path saved by ok config init, else ok up asks
  --config <file>               settings file from ok config init (an explicit file must exist)
  --workload-kubeconfig <path>  output kubeconfig (default: <ok config>/kubeconfigs/<name>.yaml)
  -v, --verbose                 technical details and live Make output instead of a log

<ok config> is $XDG_CONFIG_HOME/ok, else ~/.config/ok. Directories are created
with mode 0700 only when ok up runs. Make output goes to a private (0600) log in
<ok config>/logs, created after your first confirmation. The log is raw Make
output and may contain sensitive information; nothing is removed or masked.

CLI v1.0 supports only the Same-Plane Talos/KubeVirt operator workflow: the
management cluster also hosts the cluster VMs. ok up never uses KUBECONFIG or
your current kubectl context for the management cluster. It runs only from the
verified bundle or clean checkout the CLI was built from, checks pinned
ok-linux and Cilium inputs, and asks you to type "provision <name>" before
make new and "bootstrap <name>" before make bootstrap. Nothing is retried or
cleaned up automatically. A finished bootstrap is not a readiness check: verify
the cluster yourself.

Read-only preview without any changes:
  ok cluster plan -f <cluster.yaml>

Explicit form (unchanged):
  ok up --mode operator --topology same-plane -f <cluster.yaml> --workload-kubeconfig <private-dir>/<cluster>.yaml

Legacy kind: Cluster manifests keep using the Runner workflow (ok up -f <manifest> --dry-run|--prepare|--live).

BYOH workspaces (installed OKLab release): ok up --workspace /abs/<workspace>, or
ok up inside the workspace; ok up --workspace /abs/<workspace> --help shows that workflow.
`)
}

func writeClusterHelp(output io.Writer) {
	fmt.Fprint(output, `Create, inspect, and explicitly destroy bounded cluster workflows

Usage:
  ok cluster <command> [flags]

Commands:
  plan        Validate a Make-backed ClusterRequest and print a read-only plan
  provision   Operator-confirmed Talos/KubeVirt provisioning through trusted Make
  create      Validate, prepare, or explicitly execute a Bare-MVP run
  destroy     Interactively tear down a cluster through the existing lifecycle
  stage       Expert stage-level commands
  dry-run     Read-only HTTP validation service (expert)

Start with "ok cluster plan --help", "ok cluster create --help", or "ok cluster destroy --help".
`)
}

func writeClusterPlanHelp(output io.Writer) {
	fmt.Fprint(output, `Build a read-only plan for the trusted Make Talos/KubeVirt reference workflow

Usage:
  ok cluster plan -f <cluster.yaml>

Accepts cli.openkubes.io/v1alpha1 ClusterRequest with profile talos-kubevirt-reference.
The command reads and validates the request only. It never invokes Make, kubectl,
the renderer, or any other external command, and it writes no files.
`)
}

func writeClusterProvisionHelp(output io.Writer) {
	fmt.Fprint(output, `Provision the Talos/KubeVirt reference profile through the trusted Make workflow

Usage:
  ok cluster provision --topology same-plane -f <cluster.yaml> --workload-kubeconfig <private-dir>/<cluster>.yaml

M2b provisions only same-plane Talos/KubeVirt: management and provider are the
same API identity. Explicit topology selection is mandatory; external-provider
configuration is rejected. Original config/render and live UIDs are preserved
for strict schema-3 destruction through ok cluster destroy --topology same-plane.

Requires an interactive terminal, a private explicit HTTPS management kubeconfig
without external credential plugins, the pinned sibling ok-linux checkout and
the digest-verified local Cilium chart. It requires two
exact confirmations: before make new, then after reviewing the published
scaffold and resolved network values before make bootstrap. Failures and
cancellation stop without retry, rollback or cleanup. Successful Make exit is
not independent cluster-readiness verification. This local operator command
does not create Runner grants or expose an agent/MCP provisioning API.
`)
}

func writeAuthorityHelp(output io.Writer) {
	fmt.Fprint(output, `Prepare and operate the bounded stage authority

Usage:
  ok authority stage <command> [flags]

Commands:
  stage   Build policy and packages or explicitly activate the stage authority

Run "ok authority stage --help" for the expert command boundary.
`)
}

func writeAuthorityStageHelp(output io.Writer) {
	fmt.Fprint(output, `Bounded stage-authority commands

Usage:
  ok authority stage <command> [flags]

Commands:
  policy           Build a Plan-bound authority policy offline
  package          Build an immutable activation package offline
  materialize      Write verified private activation material locally
  launch prepare   Build and review an installation plan offline
  launch execute   Install the exact authority objects; requires --execute
  serve            Run the bounded authority service (Stage-7 signing disabled)

Preparing, packaging, or materializing is not live authorization. Launch
execute is a separate mutation boundary and requires separate approval.
`)
}

func writeEvidenceHelp(output io.Writer) {
	fmt.Fprint(output, `Operate independent evidence services

Usage:
  ok evidence observability <command> [flags]

Commands:
  observability   Serve independently verifiable Observability evidence

Run "ok evidence observability --help" for service-specific help.
`)
}

func writeEvidenceObservabilityHelp(output io.Writer) {
	fmt.Fprint(output, `Serve independent Observability evidence

Usage:
  ok evidence observability serve [flags]

The service is a separate trust domain from the stage authority and runner.
Starting it opens its configured listener; inspect leaf help before launch.
`)
}

func writeClusterDryRunHelp(output io.Writer) {
	fmt.Fprint(output, `Serve the expert read-only validation endpoint

Usage:
  ok cluster dry-run serve [flags]

This is the legacy HTTP validation service. For a one-shot Bare-MVP workflow,
use "ok cluster create --file ... --dry-run".
`)
}

func writeClusterCreateHelp(output io.Writer) {
	fmt.Fprint(output, `Validate cluster intent; manifest execution is currently blocked

Usage:
  ok up cluster-template
  ok up network-suggest --file cluster.yaml --online --output cluster.proposed.yaml
  ok up --file cluster.yaml --dry-run
  ok up --file cluster.yaml --prepare       # automatic local preparation only
  ok up --file cluster.yaml                 # local preparation; execution remains blocked

Expert workflows (scripts must select an explicit mode):
  ok up render --file cluster.yaml --output <new-private-directory>
  ok up --file cluster.yaml --prepare --contract <reviewed-contract.yaml> --output <new-private-directory>
  ok up --file cluster.yaml --prepare --contract <reviewed-contract.yaml> --output <new-private-directory> --runtime-inputs <private-references.json>
  ok up --file cluster.yaml --prepared-dir <existing-preparation> --dry-run
  ok up --file cluster.yaml --prepared-dir <existing-preparation> --live --execute \
    --expected-manifest-digest sha256:<digest> --independent-evidence-public-key <file> \
    --terminal-marker /absolute/private-dir/executor-terminal
  ok up --file <private-manifest.json> --dry-run
  ok up --file <private-manifest.json> --prepare
  ok cluster create requirements
  ok cluster create scaffold --name <new-name> --output <new-private-directory>
  ok cluster create manifest-template
  ok cluster create plan-template
  ok cluster create --file <private-manifest.json> --dry-run
  ok cluster create --file <private-manifest.json> --prepare
  ok cluster create --file <private-manifest.json> --live --execute \
    --expected-manifest-digest sha256:<digest> \
    --independent-evidence-public-key <file> \
    --terminal-marker /absolute/private-dir/executor-terminal

"ok up" is an exact shorthand for "ok cluster create", including preparation
subcommands and legacy contract-planning flags. A friendly YAML without a mode
starts automatic local Contract/plan/policy-request preparation without technical
file prompts. The current CLI has no connected reviewed platform controller:
preparation stops AWAITING_PLATFORM_AUTHORITY (NO-GO), and the cluster is not
started. Do not create a platform handoff file manually. No platform credential
issuer is connected.
Even with matching platform inputs, the current v3/v4 workload credential policy
denies the runner handoff before confirmation and Stage 1. Static preparation is
not execution readiness; a reviewed bounded workload credential bootstrap is required.
Trusted source paths come from ok config init; credentials are never inferred
from general config, issued or renewed. No terminal or no explicit ok: no runner.
Preparation is managed privately in <OS user config directory>/ok/runs/<name>.
No --prepared-dir, digest or marker flags are needed for the guided command.
Existing unstarted preparation is reverified, not rerendered. Changed inputs or
partial preparation stop; an execution start fence blocks automatic replay even
after failure/interruption. Local preparation is not deployed-authority approval.

Expert workflow:
Optional YAML spec.management/spec.infrastructure may each select kubeconfig
and optional context. Supply both references or neither. A single context is
unambiguous; multiple contexts require an explicit context (never implicit
current-context). ~/ expands in these paths; relative paths use the YAML directory.
Explicit references are inspected locally, including dry-run; no credentials are
imported and no auth plugin/global context is run/changed. API/CA targets must
match the existing bounded runtime authorities/provider access before execution.
Friendly YAML --prepare checks local Contract/projection inputs and generates
credential-free stage artifacts and a verified seven-stage NO-GO plan from the
versioned talos-kubevirt-mvp recipe (only its reviewed E/P revisions). It
uses the reviewed Contract recipe when --contract is omitted. An expert --output
selects a new directory; with no expert input flags, --prepare manages the local
preparation and platform request, never a live confirmation.
Without --runtime-inputs, YAML --prepare exits
non-zero with a static NO-GO receipt. Explicit private 0600 --runtime-inputs may
reference existing credentials and distinct Stage Authority/evidence trust keys;
these files are locally parsed without opening a network client. Only the existing
full-run verifier can complete the handoff as PREPARED_NOT_AUTHORIZED (exit zero).
It does not verify installed RBAC/authority policies, network access or convergence.
Live still requires separate approval for the generated technical JSON manifest.
Flatcar and Ubuntu templates exist, but their bounded runner
integration is not enabled; these profiles do not fall back to Talos.
Optional local paths: --lifecycle-root, --ok-linux-path, --config (or saved paths).
YAML --live requires an existing private --prepared-dir. Its fixture binds the
original normalized YAML to the verified technical manifest. No re-rendering,
implicit preparation, automatic retry or extra executor. --prepared-dir also
supports --dry-run (local credential reads, no API contact), never --prepare or JSON.
All original live gates remain mandatory. No separate binding command is needed.
All options below work with either spelling; technical JSON manifest/evidence requirements
and operation receipts are unchanged. Bare "ok up" only displays this help.

Expert modes (exactly one is required outside guided YAML):
  --dry-run    Verify all bound local inputs and print a non-mutating summary
  --prepare    Validate locally; certificate-bound manifests currently fail closed
  --live       Currently blocked before Stage 1 pending bounded credential bootstrap;
               --execute does not bypass this restriction

Input:
  -f, --file   Friendly cluster YAML or private Bare-MVP full-run manifest

Live inputs:
  --terminal-marker must be an absolute path naming an absent executor-terminal
                    file in an existing private directory (mode 0700 or stricter)

Safety:
  The scaffold command is offline and create-only: it refuses an existing
  output path and writes owner-only templates containing invalid placeholders.
  Dry-run and prepare read and validate referenced private inputs locally, but
  do not contact a cluster, open a network client, or execute a stage.
  Their JSON receipts report apiContacted=false, authorizationConsumed=false,
  mutationAllowed=false, and the next required operator action.
  Current private-manifest --dry-run, --prepare and --live requests reject
  unsupported certificate mode before stages, API calls or grant issuance.
  The same credential dependency blocks downstream Stages 8-12 / PlatformReady.
  No completing Stage 1-7 or Stage 1-12 live workflow is supported yet.

Provider access:
  The lifecycle operator owns provider credential validity and rotation after
  ok exits. The CLI does not renew provider credentials. Offline validation
  does not prove ongoing provider access or future cluster availability.

Legacy contract-planning flags remain available for compatibility; use
"ok cluster stage --help" for the expert runner surface.
`)
}

func writeClusterCreateRequirementsHelp(output io.Writer) {
	fmt.Fprint(output, `Print the machine-readable Bare-MVP input contract

Usage:
  ok cluster create requirements [--format ok-cli-cluster-create-requirements/v1|ok-cli-cluster-create-requirements/v2]

The command reads no file, opens no network client, and emits static JSON for
renderer and packaging integrations. The contract reports that Stage 8-12
post-runtime material is not required for Bare-MVP. It does not prepare or
authorize a run.

The default v1 omits providerAccessOwnership. Explicit v2 includes that
descriptive handoff metadata: the lifecycle operator
owns ongoing provider access; it adds no manifest fields or renewal authority.
Both versions retain the historical workflow schema, including liveMutationAllowed.
That field is not runtime readiness: certificate-bound live execution is blocked.
`)
}

func writeClusterCreateManifestTemplateHelp(output io.Writer) {
	fmt.Fprint(output, `Print a non-authorizing Bare-MVP manifest skeleton

Usage:
  ok cluster create manifest-template

The command reads no file and opens no network client. Its JSON output contains
invalid placeholder identities and paths by design; an authoritative renderer
must replace every placeholder and bind all referenced artifacts before the
result can pass "ok cluster create --file ... --dry-run".
`)
}

func writeClusterCreatePlanTemplateHelp(output io.Writer) {
	fmt.Fprint(output, `Print a non-authorizing seven-stage Bare-MVP plan skeleton

Usage:
  ok cluster create plan-template

The command reads no file and opens no network client. The plan fixes the exact
Stage 1-7 order and authorizationState NO-GO. Its placeholder identities and
digests are deliberately invalid until supplied by an authoritative renderer.
`)
}

func writeClusterCreateScaffoldHelp(output io.Writer) {
	fmt.Fprint(output, `Create a private, non-authorizing Bare-MVP workspace

Usage:
  ok cluster create scaffold --name <new-name> --output <new-private-directory>

The name is used for both the cluster and Contract namespace/name. The output
directory must not exist; scaffold never reuses or overwrites it. It creates
owner-only plan and full-run manifest templates with deliberately invalid
digest and endpoint placeholders. It reads no cluster state, contacts no API,
and grants no mutation authority.
`)
}

func writeClusterStageHelp(output io.Writer) {
	fmt.Fprint(output, `Expert stage-level runner commands

Usage:
  ok cluster stage <command> ...

Command groups:
  attempt     Verify an exact execution attempt
  inspect     Inspect the next plan-bound stage without mutation
  resume      Verify a durable receipt prefix
  run         Prepare or execute bounded stage sequences
  observe     Run bounded read-only observation stages
  bind        Bind runtime identity
  evaluate    Evaluate correlated evidence
  evidence    Produce or package independent evidence
  package     Build an offline activation package
  launch      Prepare or explicitly execute an activation

These commands expose internal safety seams. Most operators should use
"ok cluster create --file ... --dry-run" first.
`)
}

func writeClusterStageRunHelp(output io.Writer) {
	fmt.Fprint(output, `Execute plan-bound stages through the expert runner

Usage:
  ok cluster stage run [flags]
  ok cluster stage run enablement [flags]
  ok cluster stage run target-access [flags]
  ok cluster stage run full prepare [flags]
  ok cluster stage run full execute [flags] --execute

Manual Bare-MVP order across the expert command groups:
  1. cluster stage run                 provider-prerequisites
  2. cluster stage run                 cluster-lifecycle
  3. cluster stage observe lifecycle   lifecycle-observation
  4. cluster stage run enablement      enablement
  5. cluster stage observe network     network-observation
  6. cluster stage bind runtime        runtime-binding
  7. cluster stage run target-access   target-access

Every step is bound to the reviewed Plan and the exact durable receipt prefix.
Mutation-capable execute or launch commands require their own explicit
--execute gate and separate approval. Never replay a stopped or uncertain
mutation; preserve its receipt and inspect the durable state first.

The product private-manifest path is blocked pending bounded credential
bootstrap. Recovery execution is disabled; these flags grant no continuation.
The commands above retain diagnostic and separately supported expert surfaces.
`)
}

func writeClusterStageRunFullHelp(output io.Writer) {
	fmt.Fprint(output, `Inspect or package a manifest-bound runner (live execution currently blocked)

Usage:
  ok cluster stage run full prepare [flags]
  ok cluster stage run full execute [flags] --execute
  ok cluster stage run full package [flags]
  ok cluster stage run full materialize [flags]
  ok cluster stage run full launch prepare [flags]
  ok cluster stage run full launch execute [flags] --execute

Commands:
  prepare          Reject unsupported manifests locally before execution
  execute          Currently rejected before Stage 1
  package          Build the immutable Job-activation package offline
  materialize      Write a verified private execution bundle
  launch prepare   Build and review the four-object installation plan offline
  launch execute   Currently rejected before any activation API request

Current certificate-bound manifests are rejected before Stage 1, APIs or grants.
Prepare/execute and Job launch cannot enable the Stage 1-7 or Stage 1-12 path.
Offline bundle inspection/packaging is not execution readiness. Bounded credential
bootstrap remains an open dependency. Recovery execution is disabled.
`)
}

func writeClusterStageObserveHelp(output io.Writer) {
	fmt.Fprint(output, `Run bounded stage observations

Usage:
  ok cluster stage observe lifecycle [flags]
  ok cluster stage observe network [flags]
  ok cluster stage observe platform [flags]

Commands:
  lifecycle   Observe CAPI/provider lifecycle evidence (Bare-MVP Stage 3)
  network     Observe workload network readiness (Bare-MVP Stage 5)
  platform    Observe post-runtime platform evidence (Stage 11)

Direct observation commands do not repair or reconcile resources. Packaging
and launch subcommands are expert activation paths; a launch execute command
may create its exact activation objects and requires --execute.
`)
}

func writeClusterStageBindHelp(output io.Writer) {
	fmt.Fprint(output, `Bind verified runtime identity

Usage:
  ok cluster stage bind runtime [flags]
  ok cluster stage bind runtime launch prepare [flags]
  ok cluster stage bind runtime launch execute [flags] --execute

The direct runtime command is Bare-MVP Stage 6. It consumes the exact lifecycle
and network receipt prefix and emits bound runtime material. Launch prepare is
offline; launch execute is a separate mutation-capable activation boundary.
`)
}
