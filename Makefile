# engine-adapter-headless — the headless holder.
#
#   make build    — debug build
#   make test     — run the test suite
#   make fmt      — check formatting
#   make clippy   — lint (warnings are errors)
#   make check    — fmt + clippy + test (what CI runs)
#   make run      — run the holder (reads HOLDER_* env vars)
#   make lock     — generate/refresh Cargo.lock
#   make docker   — build the scratch/musl container image
#   make clean    — remove build artifacts

IMAGE ?= sirosfoundation/headless-holder

.PHONY: build test fmt clippy check run lock docker clean

build:
	cargo build

test:
	cargo test --locked

fmt:
	cargo fmt --all -- --check

clippy:
	cargo clippy --locked --all-targets -- -D warnings

check: fmt clippy test

run:
	cargo run

lock:
	cargo generate-lockfile

docker:
	docker build -t $(IMAGE) .

clean:
	cargo clean
