# Môi trường build/test. Máy dev không cần cài Rust.
FROM rust:1.89
RUN apt-get update && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/* \
    && rustup component add clippy rustfmt \
    && git config --global user.email "dev@example.com" \
    && git config --global user.name "dev"
WORKDIR /app
