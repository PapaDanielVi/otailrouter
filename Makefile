# otailrouter developer tasks. Run `make` to list the common targets.
SHELL := /bin/sh

CARGO   ?= cargo
BIN     := otailrouter
RELEASE := target/release/$(BIN)

.DEFAULT_GOAL := help
.PHONY: help build release run check fmt fmt-check clippy test test-all test-netns doc audit install clean verify docker

help: ## List available targets.
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

build: ## Build the workspace in debug mode.
	$(CARGO) build --workspace

release: ## Build the optimized release binary.
	$(CARGO) build --workspace --release

run: ## Run the CLI. Pass arguments with ARGS, e.g. make run ARGS="server status".
	$(CARGO) run --release --bin $(BIN) -- $(ARGS)

check: ## Type-check the workspace without producing binaries.
	$(CARGO) check --workspace --all-targets

fmt: ## Format all source with rustfmt.
	$(CARGO) fmt --all

fmt-check: ## Verify formatting without modifying files.
	$(CARGO) fmt --all -- --check

clippy: ## Lint the workspace, denying warnings.
	$(CARGO) clippy --workspace --all-targets -- -D warnings

test: ## Run the unit test suite.
	$(CARGO) test --workspace

test-all: ## Run every test target in the workspace.
	$(CARGO) test --workspace --all-targets

test-netns: release ## Run the Linux netns integration harness (requires root).
	sudo ./tests/netns/run.sh "$(CURDIR)/$(RELEASE)"

doc: ## Build the workspace API docs.
	$(CARGO) doc --workspace --no-deps

audit: ## Scan dependencies for known security advisories.
	$(CARGO) audit

install: ## Install the binary into ~/.cargo/bin.
	$(CARGO) install --path crates/otailrouter --locked

clean: ## Remove build artifacts.
	$(CARGO) clean

verify: fmt-check clippy test-all ## Full pre-commit gate: format, lint and test.

docker: ## Build the container image locally.
	docker build -t $(BIN):local .
