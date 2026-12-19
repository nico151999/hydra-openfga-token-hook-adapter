FROM rust:1.99.1-bookworm AS builder

WORKDIR /src

COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo 'fn main() {}' > src/main.rs \
    && cargo build --release --locked \
    && rm -rf src

COPY src ./src
RUN touch src/main.rs && cargo build --release --locked

FROM gcr.io/distroless/cc-debian12:nonroot

COPY --from=builder /src/target/release/hydra-openfga-token-hook-adapter /usr/local/bin/hydra-openfga-token-hook-adapter

USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/hydra-openfga-token-hook-adapter"]
