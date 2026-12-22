# Enclave on Intel TDX (Phala Cloud, dstack): one image holding the enclave, the chain service and
# the gateway, x86_64. Built reproducibly (pinned bases, --locked,
# fixed timestamps), so anyone can rebuild it and get the same digest, the digest the compose pins.
#   build: phala/build-image.sh       compose: phala/compose.sh <image@sha256:...>
FROM rust:1.98-bookworm@sha256:93ce27a88655056a51dbdd8f5f2d7ddc071c7b0070fb288a37b5a285fc83971e AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY vendor ./vendor
COPY src ./src
ENV CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_STRIP=symbols
RUN CARGO_BUILD_JOBS=3 cargo build --release --locked --bin pool_enclave --bin pool_hostd --bin ex_app

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
# the chain service and gateway ask public chain APIs through curl, over HTTPS. Packages come from
# a Debian snapshot of a fixed date, so a rebuild installs exactly the same files.
RUN rm -f /etc/apt/sources.list.d/debian.sources \
 && echo 'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/20251216T000000Z bookworm main' > /etc/apt/sources.list \
 && echo 'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian-security/20251216T000000Z bookworm-security main' >> /etc/apt/sources.list \
 && apt-get update && apt-get install -y --no-install-recommends curl ca-certificates \
 && rm -rf /var/lib/apt/lists/* /var/log/* /var/cache/ldconfig/aux-cache /var/cache/debconf/*-old
# regtest, signet or mainnet: part of the image, so part of the compose hash the KMS checks
ARG BITCOIN_NETWORK=regtest
ARG RELEASE=1
COPY --from=build /src/target/release/pool_enclave /src/target/release/pool_hostd /src/target/release/ex_app /usr/local/bin/
COPY web /opt/enclave/web
ENV BITCOIN_NETWORK=$BITCOIN_NETWORK ENCLAVE_RELEASE=$RELEASE
CMD ["/usr/local/bin/pool_enclave"]
