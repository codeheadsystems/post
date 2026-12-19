# SPDX-FileCopyrightText: 2026 The post authors
# SPDX-License-Identifier: MIT

# Runs the project's checks locally, mirroring .github/workflows/ci.yml.
#
#   make              same as `make test`
#   make test         unit, vector and conformance tests for Java, Go, Rust and tools
#   make lint         formatters, vet, clippy, REUSE and license checks
#   make interop      cross-library interop matrix (slow)
#   make drill        upgrade drill (slow)
#   make fuzz         short fuzz smoke runs (Rust fuzzing needs nightly and cargo-fuzz)
#   make all          lint, test, interop and drill
#
# Override tool paths if they are not on PATH, e.g. `make GO=~/sdk/go1.27.4/bin/go`.

GO      ?= go
GOFMT   ?= $(shell $(GO) env GOROOT 2>/dev/null)/bin/gofmt
CARGO   ?= cargo
PYTHON  ?= python3
UVX     ?= uvx
GRADLEW ?= ./gradlew
FUZZ_SECONDS ?= 30
RUST_NIGHTLY ?= nightly

# tools/interop/run.py and tools/drill/run.py run `go` from PATH. When GO names
# a Go other than the one on PATH, put its directory first so they use it too.
GO_BIN := $(shell command -v $(GO) 2>/dev/null)
ifneq ($(GO_BIN),$(shell command -v go 2>/dev/null))
ifneq ($(GO_BIN),)
export PATH := $(patsubst %/,%,$(dir $(GO_BIN))):$(PATH)
endif
endif

.DEFAULT_GOAL := test

.PHONY: all test lint interop drill fuzz \
        test-java test-go test-rust test-tools \
        lint-go lint-rust lint-reuse lint-licenses \
        fuzz-java fuzz-go fuzz-rust

all: lint test interop drill

# ---- tests ----------------------------------------------------------------

test: test-java test-go test-rust test-tools

# `gradlew build` compiles, runs all tests (including VectorsUpToDateTest) and the jar checks.
test-java:
	cd java && $(GRADLEW) build

test-go:
	cd go && $(GO) test -race ./...
	cd go && $(GO) test -race -tags post_unstable_format_1 ./...

test-rust:
	cd rust && $(CARGO) test --locked
	cd rust && $(CARGO) test --locked -p post-cli --features unstable-format-1

test-tools:
	$(PYTHON) -m unittest discover -s tools/release

# ---- lint -----------------------------------------------------------------

lint: lint-go lint-rust lint-reuse lint-licenses

lint-go:
	@cd go && out="$$($(GOFMT) -l .)" && { test -z "$$out" || { echo "gofmt needed:"; echo "$$out"; exit 1; }; }
	cd go && $(GO) vet ./...
	cd go && $(GO) vet -tags post_unstable_format_1 ./...

lint-rust:
	cd rust && $(CARGO) fmt --all --check
	cd rust && $(CARGO) clippy --all-targets --locked -- -D warnings
	cd rust && $(CARGO) clippy --all-targets --locked -p post-envelope -p post-cli \
		--features post-cli/unstable-format-1 -- -D warnings

lint-reuse:
	$(UVX) --from 'reuse==6.3.0' reuse lint

lint-licenses:
	cd rust && $(PYTHON) ../tools/check-licenses.py

# ---- cross-library ----------------------------------------------------------

interop:
	$(PYTHON) tools/interop/run.py

drill:
	$(PYTHON) tools/drill/run.py

# ---- fuzz smoke tests ---------------------------------------------------------

fuzz: fuzz-java fuzz-go fuzz-rust

fuzz-java:
	cd java && $(GRADLEW) :post:fuzz -PfuzzSeconds=$(FUZZ_SECONDS)
	cd java && $(GRADLEW) :post:fuzz -PfuzzTarget=BodyFuzzTarget -PfuzzSeconds=$(FUZZ_SECONDS)
	cd java && $(GRADLEW) :post:fuzz -PfuzzTarget=JwkFuzzTarget -PfuzzSeconds=$(FUZZ_SECONDS)

fuzz-go:
	cd go && $(GO) test -run '^$$' -fuzz '^FuzzHeaderParser$$' -fuzztime $(FUZZ_SECONDS)s -fuzzminimizetime 1s .
	cd go && $(GO) test -run '^$$' -fuzz '^FuzzBodyReader$$' -fuzztime $(FUZZ_SECONDS)s -fuzzminimizetime 1s .
	cd go && $(GO) test -run '^$$' -fuzz '^FuzzOpenPSK$$' -fuzztime $(FUZZ_SECONDS)s -fuzzminimizetime 1s ./internal/hpkepsk
	cd go && $(GO) test -run '^$$' -fuzz '^FuzzJWK$$' -fuzztime $(FUZZ_SECONDS)s -fuzzminimizetime 1s .

fuzz-rust:
	mkdir -p rust/fuzz/corpus/header_parser
	cd rust && $(CARGO) +$(RUST_NIGHTLY) fuzz run -O header_parser fuzz/corpus/header_parser \
		../java/post/src/fuzz/seeds -- -max_total_time=$(FUZZ_SECONDS)
	cd rust && $(CARGO) +$(RUST_NIGHTLY) fuzz run -O -s none body_reader -- -max_total_time=$(FUZZ_SECONDS)
