# The Linux pipeline's side of the matrix, for a host that isn't Linux or has no hkdfguard-pipeline:
# the tool (hkdfguard-native-linux, pipeline/), the hkdfguard CLI for `signer-key create`, and Python
# to run pipeline/seal.py, which arrives on the command line. Built from the hkdfguard-native-linux
# checkout, whose .dockerignore keeps everything but its sources out:
#
#   docker build -f pipeline/Dockerfile -t hkdfguard-interop-pipeline ../hkdfguard-native-linux
#
# Nothing here is shipped, and it holds no key: scripts/linux_pipeline.py runs it with no network, no
# mounts and a read-only file system. The compiler is the one rust-toolchain.toml pins; update both
# digests deliberately.
FROM rust:1.99.0-slim-trixie@sha256:2752b332db73fdbb7dc576f06c82ed1f312005784ef913d7e04a28f5f55dc581 AS build
WORKDIR /src
COPY . .
# Not the toolchain file: it asks rustup for clippy too, and the image is already that compiler.
RUN rm -f rust-toolchain.toml \
    && cargo build --locked --release -p hkdfguard --bin hkdfguard \
    && cargo build --locked --release -p hkdfguard-pipeline

FROM python:3.13-slim-trixie@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f
COPY --from=build /src/target/release/hkdfguard /src/target/release/hkdfguard-pipeline /usr/local/bin/
USER 65534:65534
