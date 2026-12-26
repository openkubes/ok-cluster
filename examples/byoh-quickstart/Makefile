# BYOH Quickstart for released OK CLI v1.2.0. Copy hosts.yaml.tpl to hosts.yaml.
CONFIG ?= hosts.yaml
PLAN ?= 0
override RELEASE := sha256:7c61b91f2cd18d948f05ae6fd6701512c7fcb60ba724bd6b2e876dc3a41a86e9
export CONFIG PLAN

.DEFAULT_GOAL := discover
.PHONY: quickstart discover prepare preflight generate
quickstart:
	+$(MAKE) discover
	+$(MAKE) prepare
	+$(MAKE) preflight
	+$(MAKE) generate

discover prepare preflight:
	@command -v python3 >/dev/null || { echo 'STOP: install Python 3.9 or later for the local checks.' >&2; exit 1; }
	@LC_ALL=C python3 -I -B -u ./quickstart.py "$@"

generate:
	@command -v ok >/dev/null || { echo 'STOP: install the released OK CLI v1.2.0. See README.md.' >&2; exit 1; }; \
	version=$$(ok version) || exit 1; \
	case "$$version" in 'v1.2.0 595c21d44c33ab36cc65107601cd12471ef3fae6'*) ;; \
	  *) echo 'STOP: put the released OK CLI v1.2.0 first on PATH.' >&2; exit 1;; esac; \
	if ! ok installer verify $(RELEASE) >/dev/null; then \
	  printf '%s\n' 'STOP: generation requires a verified v1.2.0 runtime.' \
	    'If it is missing, run:' \
	    '  ok installer pull ghcr.io/openkubes/ok-installer@$(RELEASE) --version v1.2.0' \
	    '  ok installer verify $(RELEASE)' >&2; \
	  exit 1; \
	fi; \
	LC_ALL=C ok installer run $(RELEASE) python3 -I -B -u ./quickstart.py "$@"
