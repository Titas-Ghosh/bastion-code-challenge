# Reproducible environment: Rust, clang + its ASan runtime (libclang-rt),
# llvm-symbolizer (for readable ASan stack traces in triage).
#
#   docker build -t bastion-sfm-fuzz .
#   docker run --rm bastion-sfm-fuzz                   # fuzz the vulnerable build, then triage
#   docker run --rm bastion-sfm-fuzz hardened 60       # fuzz the hardened build
FROM rust:1-slim-bookworm

RUN apt-get update \
 && apt-get install -y --no-install-recommends clang llvm libclang-rt-14-dev \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /work
COPY . .
RUN cargo build --release \
 && CARGO_TARGET_DIR=target/hardened cargo build --release --features hardened

COPY scripts/docker-entrypoint.sh /usr/local/bin/entrypoint
ENTRYPOINT ["entrypoint"]
CMD ["vulnerable", "30"]
