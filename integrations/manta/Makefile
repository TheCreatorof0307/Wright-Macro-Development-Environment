# MANTA — The Real World Perception/Gaming Engine
# Polyglot build system: Rust + C + Julia + Go + Python
#
# Usage:
#   make              # Build everything
#   make rust         # Build Rust ECS
#   make c            # Build C renderer
#   make julia        # Install Julia deps
#   make go           # Build Go gateway
#   make all          # Build all compiled components
#   make clean        # Remove build artifacts
#   make status       # Check build status

SHELL := /bin/bash
BASE_DIR := $(shell dirname $(realpath $(lastword $(MAKEFILE_LIST))))
CARGO_TARGET_DIR ?= /mnt/kira1/build/cargo
CARGO_JOBS ?= 2
GOMAXPROCS ?= 2
ARCHIVE_BASE := $(BASE_DIR)/../_archive/bin/wave6-manta-20261124

# ── Rust ECS ──
RUST_DIR = $(BASE_DIR)/rust
RUST_LIB = $(RUST_DIR)/target/release/libmanta_ecs.so

# ── Rust RAY ──
RAY_DIR = $(BASE_DIR)/ray
RAY_LIB = $(CARGO_TARGET_DIR)/release/libmanta_ray.so

# ── C ──
C_DIR = $(BASE_DIR)/c
C_BUILD = $(C_DIR)/build
C_LIB = $(C_BUILD)/libmanta_renderer.so

# ── Julia ──
JULIA_DIR = $(BASE_DIR)/julia
JULIA_SRC = $(JULIA_DIR)/src/MantaPhysics.jl

# ── Fortran ──
FORTRAN_DIR = $(BASE_DIR)/fortran
FORTRAN_BUILD = $(FORTRAN_DIR)/build
FORTRAN_LIB = $(FORTRAN_BUILD)/libmanta_numerics.so
MANIFOLD_LIB = $(FORTRAN_BUILD)/libmanifold_geometry.so

# ── Go ──
GO_DIR = $(BASE_DIR)/go
GO_BIN = $(GO_DIR)/manta-gateway

.PHONY: all rust ray c julia go fortran test clean status check

all: rust c fortran go status

rust: $(RUST_LIB)

$(RUST_LIB): $(wildcard $(RUST_DIR)/src/*.rs) $(RUST_DIR)/Cargo.toml
	@echo "=== Building Rust ECS ==="
	cd $(RUST_DIR) && CARGO_TARGET_DIR=$(CARGO_TARGET_DIR) cargo build --release -j $(CARGO_JOBS) --target-dir $(CARGO_TARGET_DIR)
	mkdir -p $(dir $@)
	@if [ -f "$@" ]; then mkdir -p $(ARCHIVE_BASE) && mv "$@" "$(ARCHIVE_BASE)/libmanta_ecs.so.$$(date +%s)"; fi
	cp $(CARGO_TARGET_DIR)/release/libmanta_ecs.so $@
	@echo "=== Rust ECS built: $@ ==="

ray: $(RAY_LIB)

$(RAY_LIB): $(wildcard $(RAY_DIR)/src/*.rs $(RAY_DIR)/src/*/*.rs) $(RAY_DIR)/Cargo.toml
	@echo "=== Building Rust RAY Python Extension ==="
	cd $(RAY_DIR) && PYO3_USE_ABI3_FORWARD_COMPATIBILITY=1 CARGO_TARGET_DIR=$(CARGO_TARGET_DIR) cargo build --release -j $(CARGO_JOBS) --offline --features python --target-dir $(CARGO_TARGET_DIR)
	@echo "=== Rust RAY built: $@ ==="

c: $(C_LIB)

$(C_LIB): $(C_DIR)/src/renderer.c
	@echo "=== Building C Renderer ==="
	mkdir -p $(C_BUILD)
	@if [ -f "$@" ]; then mkdir -p $(ARCHIVE_BASE) && mv "$@" "$(ARCHIVE_BASE)/libmanta_renderer.so.$$(date +%s)"; fi
	gcc -shared -fPIC -O2 -o $@ $< -lm
	@echo "=== C Renderer built: $@ ==="

julia:
	@echo "=== Checking Julia Physics ==="
	@python3 -c "import julia; print('PyJulia: OK')" 2>/dev/null || echo "PyJulia: NOT INSTALLED"
	@echo "=== Julia source: $(JULIA_SRC) ==="

fortran: $(FORTRAN_LIB) $(MANIFOLD_LIB)

$(FORTRAN_LIB): $(FORTRAN_DIR)/src/manta_numerics.f90
	@echo "=== Building Fortran Numerics ==="
	mkdir -p $(FORTRAN_BUILD)
	@if [ -f "$@" ]; then mkdir -p $(ARCHIVE_BASE) && mv "$@" "$(ARCHIVE_BASE)/libmanta_numerics.so.$$(date +%s)"; fi
	gfortran -shared -fPIC -O3 -o $@ $<
	@echo "=== Fortran Numerics built: $@ ==="

$(MANIFOLD_LIB): $(FORTRAN_DIR)/src/manifold_geometry.f90
	@echo "=== Building Fortran Manifold Geometry ==="
	mkdir -p $(FORTRAN_BUILD)
	@if [ -f "$@" ]; then mkdir -p $(ARCHIVE_BASE) && mv "$@" "$(ARCHIVE_BASE)/libmanifold_geometry.so.$$(date +%s)"; fi
	gfortran -shared -fPIC -O3 -o $@ $<
	@echo "=== Fortran Manifold Geometry built: $@ ==="

go: $(GO_BIN)

$(GO_BIN): $(wildcard $(GO_DIR)/cmd/*.go) $(GO_DIR)/go.mod
	@echo "=== Building Go Gateway ==="
	@if [ -f "$@" ]; then mkdir -p $(ARCHIVE_BASE) && mv "$@" "$(ARCHIVE_BASE)/manta-gateway.$$(date +%s)"; fi
	cd $(GO_DIR) && GOMAXPROCS=$(GOMAXPROCS) GOWORK=off go build -p $(CARGO_JOBS) -o manta-gateway ./cmd
	@echo "=== Go Gateway built: $@ ==="

test:
	@echo "=== Running MANTA Tests ==="
	cd $(RUST_DIR) && CARGO_TARGET_DIR=$(CARGO_TARGET_DIR) cargo test -j $(CARGO_JOBS)
	cd $(GO_DIR) && GOMAXPROCS=$(GOMAXPROCS) GOWORK=off go test -race -p $(CARGO_JOBS) ./...
	@echo "=== Tests Complete ==="

clean:
	@echo "=== Archiving & Cleaning Build Artifacts ==="
	cd $(RUST_DIR) && CARGO_TARGET_DIR=$(CARGO_TARGET_DIR) cargo clean -p manta-ecs --target-dir $(CARGO_TARGET_DIR) || true
	cd $(RAY_DIR) && CARGO_TARGET_DIR=$(CARGO_TARGET_DIR) cargo clean -p manta-ray --target-dir $(CARGO_TARGET_DIR) || true
	@STAMP=$$(date +%Y%m%d_%H%M%S); \
	DEST="$(BASE_DIR)/../_archive/bin/manta-clean-$$STAMP"; \
	mkdir -p "$$DEST"; \
	for f in $(RUST_LIB) $(C_LIB) $(FORTRAN_LIB) $(MANIFOLD_LIB) $(GO_BIN); do \
		if [ -f "$$f" ]; then mv "$$f" "$$DEST/"; fi; \
	done
	@echo "=== Clean complete (artifacts archived safely) ==="

status:
	@echo ""
	@echo "╔══════════════════════════════════════════════════════════════╗"
	@echo "║          MANTA Build Status                                  ║"
	@echo "╠══════════════════════════════════════════════════════════════╣"
	@echo "║                                                              ║"
	@if [ -f "$(RUST_LIB)" ]; then \
		echo "║  [✓] Rust ECS:       $$(ls -lh $(RUST_LIB) | awk '{print $$5}')               ║"; \
	else \
		echo "║  [ ] Rust ECS:       not built (make rust)                  ║"; \
	fi
	@if [ -f "$(C_LIB)" ]; then \
		echo "║  [✓] C Renderer:     $$(ls -lh $(C_LIB) | awk '{print $$5}')                ║"; \
	else \
		echo "║  [ ] C Renderer:     not built (make c)                     ║"; \
	fi
	@if [ -f "$(GO_BIN)" ]; then \
		echo "║  [✓] Go Gateway:     $$(ls -lh $(GO_BIN) | awk '{print $$5}')               ║"; \
	else \
		echo "║  [ ] Go Gateway:     not built (make go)                    ║"; \
	fi
	@echo "║  [✓] Julia Physics:  source ready (PyJulia for bridge)        ║"
	@if [ -f "$(FORTRAN_LIB)" ]; then \
		echo "║  [✓] Fortran Numerics: $$(ls -lh $(FORTRAN_LIB) | awk '{print $$5}')             ║"; \
	else \
		echo "║  [ ] Fortran Numerics: not built (make fortran)               ║"; \
	fi
	@if [ -f "$(MANIFOLD_LIB)" ]; then \
		echo "║  [✓] Manifold Geometry: $$(ls -lh $(MANIFOLD_LIB) | awk '{print $$5}')              ║"; \
	else \
		echo "║  [ ] Manifold Geometry: not built (make fortran)              ║"; \
	fi
	@if [ -f "$(RAY_LIB)" ]; then \
		echo "║  [✓] Rust RAY:       $$(ls -lh $(RAY_LIB) | awk '{print $$5}')              ║"; \
	else \
		echo "║  [ ] Rust RAY:       not built (make ray)                   ║"; \
	fi
	@echo "║  [✓] Python Bridge:  polyglot_bridge.py                       ║"
	@echo "║                                                              ║"
	@echo "╚══════════════════════════════════════════════════════════════╝"
	@echo ""

check: status
