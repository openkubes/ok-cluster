# BYOH Quickstart. Copy hosts.yaml.tpl to hosts.yaml.
CONFIG ?= hosts.yaml
PLAN ?= 0
export CONFIG PLAN

.DEFAULT_GOAL := discover
.PHONY: ready quickstart discover prepare preflight generate
ready:
	+$(MAKE) -j1 -S prepare preflight generate

quickstart: discover
	+$(MAKE) ready

discover prepare preflight:
	@command -v python3 >/dev/null || { echo 'STOP: install Python 3.9 or later for the local checks.' >&2; exit 1; }
	@LC_ALL=C python3 -I -B -u ./quickstart.py "$@"

generate:
	@command -v ok >/dev/null || { echo 'STOP: install OK CLI v1.2.0 or v1.2.1. See README.md.' >&2; exit 1; }; \
	build=$$(ok version) || exit 1; \
	case "$$build" in \
	  'v1.2.0 595c21d44c33ab36cc65107601cd12471ef3fae6') \
	    version=v1.2.0; release=sha256:7c61b91f2cd18d948f05ae6fd6701512c7fcb60ba724bd6b2e876dc3a41a86e9; \
	    source=ghcr.io/openkubes/ok-installer ;; \
	  'v1.2.1 595c21d44c33ab36cc65107601cd12471ef3fae6') \
	    version=v1.2.1; release=sha256:2667b09c3ea249743990637fa78e1100113e6fe69744bc6ae098d33da73d6d6a; \
	    source=oci-layout:/absolute/path/to/oci-layout ;; \
	  *) echo 'STOP: put the approved OK CLI v1.2.0 or v1.2.1 first on PATH.' >&2; exit 1 ;; \
	esac; \
	if ! ok installer verify "$$release" >/dev/null; then \
	  printf '%s\n' "STOP: generation requires the verified $$version runtime." \
	    'If it is missing, fetch the signed runtime as described in README.md:' \
	    "  ok installer pull \"$$source@$$release\" --version $$version" \
	    "  ok installer verify $$release" >&2; \
	  exit 1; \
	fi; \
	LC_ALL=C ok installer run "$$release" python3 -I -B -u ./quickstart.py "$@"
