# CycloneDX 1.7 JSON schemas (vendored)

Unchanged copies from https://github.com/CycloneDX/specification, tag `1.7.2`, directory `schema/`
(raw URLs `https://raw.githubusercontent.com/CycloneDX/specification/1.7.2/schema/<file>`), fetched
8 Dec 2026. `ci/validate-cbom.py` validates the CBOM of `ci/gen-cbom.py` against `bom-1.7.schema.json`
and resolves its `$ref`s (`spdx.schema.json`, `jsf-0.82.schema.json`, `cryptography-defs.schema.json`)
from this directory only, never from the network. To update, fetch the same four files from a newer
tag, update the tag here, and run `ci/test-check-cbom.sh`.

sha256:

```
73308edec3ab2d38bfffd993e96a042b594314143b6971a6e9ed98bbb6bd76ce  bom-1.7.schema.json
027b059a729a06d591bac79a584ef04f83fc32d91a826fdba6ad3c98a10e5b44  cryptography-defs.schema.json
8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae  jsf-0.82.schema.json
4b345e2329f209f34e960ae2a8e7cb46a166907e6a45e94978565925dc47b359  spdx.schema.json
```
