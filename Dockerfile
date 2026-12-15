FROM rust:1.83-bookworm AS builder
WORKDIR /src
RUN apt-get update && apt-get install -y --no-install-recommends pkg-config libssl-dev && rm -rf /var/lib/apt/lists/*
COPY . .
RUN cargo build --release --bin xrayr

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl unzip \
    && rm -rf /var/lib/apt/lists/*
ARG XRAY_VERSION=1.8.20
RUN curl -fsSL -o /tmp/xray.zip "https://github.com/XTLS/Xray-core/releases/download/v${XRAY_VERSION}/Xray-linux-64.zip" \
    && unzip /tmp/xray.zip xray -d /usr/local/bin \
    && chmod +x /usr/local/bin/xray \
    && rm /tmp/xray.zip
COPY --from=builder /src/target/release/xrayr /usr/local/bin/xrayr
COPY config /etc/XrayR
WORKDIR /etc/XrayR
ENTRYPOINT ["/usr/local/bin/xrayr", "-c", "/etc/XrayR/config.yml"]
