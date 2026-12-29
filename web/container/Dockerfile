# The probe of the website, alone in a small image.
#
# The build needs the whole Rust program, so its context is the root of the repository:
#
#   docker build --platform linux/amd64 -f web/container/Dockerfile -t ciphound-probe .
#
# Wrangler does the same at each deploy: see `build_context` in web/wrangler.toml.

FROM rust:1-bookworm AS build
# aws-lc, under rustls, can ask for cmake.
RUN apt-get update \
    && apt-get install -y --no-install-recommends cmake \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /ciphound
COPY Cargo.toml Cargo.lock build.rs ./
COPY rules rules
COPY src src
RUN cargo build --release --locked --features probe --bin ciphound-probe

# The same Debian as the build, for its C library. No shell, no package manager.
FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /ciphound/target/release/ciphound-probe /ciphound-probe
USER nonroot
ENV PORT=8080
EXPOSE 8080
ENTRYPOINT ["/ciphound-probe"]
