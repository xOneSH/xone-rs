# ClusterFuzzLite builder (GAP-1261, #2970): the checkout itself, the OSS-Fuzz build script
FROM gcr.io/oss-fuzz-base/base-builder-rust
RUN apt-get update && apt-get install -y --no-install-recommends clang libclang-dev zip python3
COPY . $SRC/xoners
WORKDIR $SRC/xoners
COPY fuzz/oss-fuzz/build.sh $SRC/
