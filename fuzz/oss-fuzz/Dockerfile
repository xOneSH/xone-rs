# OSS-Fuzz builder for xoners
FROM gcr.io/oss-fuzz-base/base-builder-rust
RUN apt-get update && apt-get install -y --no-install-recommends clang libclang-dev zip python3
RUN git clone --depth 1 https://github.com/xOneSH/xone-rs xoners
WORKDIR $SRC/xoners
COPY build.sh $SRC/
