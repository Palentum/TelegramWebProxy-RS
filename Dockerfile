# 编译静态二进制并导出到 dist/：
#   docker build -o dist .
FROM rust:1.100-alpine AS build
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked && cp target/release/telegram-webproxy /

FROM scratch
COPY --from=build /telegram-webproxy /
