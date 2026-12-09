.PHONY: all build test prove clean

all: build test prove

build:
	cargo build --release

test:
	cargo test --release

prove: build
	./target/release/ed25519-cert-tool prove-math

clean:
	cargo clean
