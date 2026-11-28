#!/usr/bin/env bash
# Tests of the dependency-free example under examples/event-consumer (issue #729). Needs Node 22.6 or later.
set -euo pipefail
cd "$(dirname "$0")/../examples/event-consumer"
node --experimental-strip-types --test test/consumer.test.ts
