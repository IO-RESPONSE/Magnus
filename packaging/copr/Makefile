# COPR "make srpm" entry point for Magnus -- TEMPLATE, not yet live.
#
# COPR only looks for this file at the repository root, as .copr/Makefile
# (path relative to the repository root; the srpm target is then invoked
# from the SCM subdirectory, which for Magnus is the root). It lives under
# packaging/copr/ for now because the COPR preparation work is scoped to
# packaging/. Promoting it is a one-file copy, to be done deliberately at
# submission time (see packaging/COPR.md "Route B"):
#
#     mkdir -p .copr && cp packaging/copr/Makefile .copr/Makefile
#
# Until that copy exists in the pushed tree, the SCM make_srpm method will
# not work; use the SRPM-upload route (COPR.md "Route A") instead. This
# file also works in place for a local dry run:
#
#     make -f packaging/copr/Makefile srpm outdir=/tmp/srpms spec=packaging/magnus.spec
#
# COPR invokes it as:
#
#     make -f <cloned_repodir>/.copr/Makefile srpm outdir="<outdir>" spec="<spec_path>"
#
# inside a mock chroot (latest Fedora) with root privileges. That
# SRPM-generation chroot is the one place network is available; the recipe
# below uses it only to install the SRPM-generation tools if they are
# missing. The sources themselves come from the checkout alone
# (packaging/copr/build-srpm.sh downloads nothing), and the per-chroot RPM
# builds that follow run with network disabled and resolve only the spec's
# declared BuildRequires from the chroot repositories.

outdir ?= $(CURDIR)/dist-srpm
spec   ?= packaging/magnus.spec

# Resolve the repository root from this file's location so the recipe works
# both as .copr/Makefile (<root>/.copr/) and in place under
# packaging/copr/ (<root>/packaging/copr/). File location comes first:
# git may not be installed yet in COPR's SRPM-generation chroot (the recipe
# installs it), and the caller's cwd may be some other repository.
MAKEFILE_DIR := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
REPO_ROOT := $(shell \
	for cand in "$(MAKEFILE_DIR)/../.." "$(MAKEFILE_DIR)/.."; do \
		if [ -x "$$cand/packaging/copr/build-srpm.sh" ]; then \
			(cd "$$cand" && pwd); break; \
		fi; \
	done)
ifeq ($(REPO_ROOT),)
REPO_ROOT := $(shell git rev-parse --show-toplevel 2>/dev/null)
endif

srpm:
	@missing=""; \
	for tool in git tar gzip rpmbuild; do \
		command -v $$tool >/dev/null 2>&1 || missing="$$missing $$tool"; \
	done; \
	if [ -n "$$missing" ]; then \
		echo "SRPM-generation tool(s) missing:$$missing"; \
		if command -v dnf >/dev/null 2>&1; then \
			dnf -y install rpm-build git tar gzip; \
		else \
			echo "ERROR: no dnf to install them; install rpm-build git tar gzip" >&2; \
			exit 3; \
		fi; \
	fi
	$(REPO_ROOT)/packaging/copr/build-srpm.sh "$(outdir)" "$(spec)"

.PHONY: srpm
