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
	@command -v ok >/dev/null || { echo 'STOP: install the OK CLI of your release (v1.3.0 or v1.2.3). See README.md.' >&2; exit 1; }; \
	build=$$(ok version) || exit 1; \
	case "$$build" in \
	  'v1.2.3 becfff5e444b23d83facd19b113a59bd37c0a5a2') version=v1.2.3; release=sha256:f724501bcf6363cbfbae79f62a481a4cbbe370eea76db92ccfaf0bb182d65f12; source=ghcr.io/openkubes/ok-installer ;; \
	  'v1.3.0 3b453e04634f3a2aaae38c2d9c423ae6ee81425b') version=v1.3.0; release=sha256:b2b585fb39d1e7cabaf2add650fc2f31ce9582ac0163a97aa8c7ca4211969d5a; source=ghcr.io/openkubes/ok-installer ;; \
	  *) echo 'STOP: put an approved OK CLI (v1.3.0 or v1.2.3) first on PATH.' >&2; exit 1 ;; \
	esac; \
	if ! ok installer verify "$$release" >/dev/null; then \
	  printf '%s\n' "STOP: generation requires the verified $$version runtime." \
	    'If it is missing, fetch the signed runtime as described in README.md:' \
	    "  ok installer pull \"$$source@$$release\" --version $$version" \
	    "  ok installer verify $$release" >&2; \
	  exit 1; \
	fi; \
	LC_ALL=C ok installer run "$$release" python3 -I -B -u ./quickstart.py "$@"
