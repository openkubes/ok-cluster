package main

// Keep legacy up/create compatibility except when the user explicitly chooses
// the new operator mode. No legacy command may silently gain Make privileges.
func canonicalProductArguments(arguments []string) []string {
	offset := 0
	if len(arguments) > 0 && arguments[0] == "help" {
		offset = 1
	}
	if len(arguments) <= offset {
		return arguments
	}
	var command []string
	consumed := 1
	switch {
	case arguments[offset] == "up" && hasFlag(arguments[offset+1:], "--cluster"):
		return arguments // the named installation dispatcher validates the selected workload
	case arguments[offset] == "up" && (routeByoh(arguments[offset+1:]) || selectedInstallation(arguments[offset+1:])):
		// BYOH through the verified Universal Installer release: --topology byoh,
		// --workspace <bound workspace>, or the current directory is one.
		return arguments
	case arguments[offset] == "up" && hasExplicitUpMode(arguments[offset+1:]):
		return arguments // the new operator dispatcher validates exact allowed mode
	case arguments[offset] == "up" && (len(arguments) == offset+1 ||
		(len(arguments) == offset+2 && isHelpArgument(arguments[offset+1]))):
		return arguments // help, or the guided ok up in an interactive terminal
	case offset == 0 && arguments[offset] == "up" && simpleUpHandles(arguments[offset+1:]):
		return arguments // simple operator UX; Runner subcommands, flags and manifests keep the Runner route
	case arguments[offset] == "up":
		command = []string{"cluster", "create"} // preserve existing runner semantics
	case len(arguments) > offset+1 && arguments[offset] == "destroy" && arguments[offset+1] == "cluster":
		command = []string{"cluster", "destroy"}
		consumed = 2
	default:
		return arguments
	}
	normalized := append([]string{}, arguments[:offset]...)
	normalized = append(normalized, command...)
	return append(normalized, arguments[offset+consumed:]...)
}

// Any explicit --mode or --mode=... is reserved for the new operator router;
// malformed/unsupported modes fail closed there instead of falling back to Runner.
func hasExplicitUpMode(args []string) bool {
	for _, arg := range args {
		if arg == "--mode" || len(arg) > len("--mode=") && arg[:len("--mode=")] == "--mode=" {
			return true
		}
	}
	return false
}
