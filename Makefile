PREFIX ?= $(HOME)/.local

.PHONY: build install test check fmt clippy clean release

build:
	cargo build --release --locked

install: build
	install -d -m 0755 "$(PREFIX)/bin"
	install -m 0755 target/release/sweep "$(PREFIX)/bin/sweep"
	"$(PREFIX)/bin/sweep" --version

test:
	cargo test --locked

fmt:
	cargo fmt --all -- --check

clippy:
	cargo clippy --all-targets --locked -- -D warnings

check: fmt clippy test

release:
	@test -n "$(VERSION)" || (echo "Usage: make release VERSION=1.0.1 (or VERSION=patch) [PUSH=1] [ALLOW_DIRTY=1]" >&2; exit 2)
	./scripts/release.sh "$(VERSION)" \
		$(if $(filter 1 true yes,$(PUSH)),--push,) \
		$(if $(filter 1 true yes,$(ALLOW_DIRTY)),--allow-dirty,)

clean:
	cargo clean
