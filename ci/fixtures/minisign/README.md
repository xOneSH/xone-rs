# minisign verify-only fixture

`minisign-0.12.tar.gz.minisig` is the published signature of the upstream minisign 0.12 source
tarball (https://github.com/jedisct1/minisign/releases/tag/0.12), made by the minisign project's
release key:

    RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3

It is a real signature over a different file, so `minisign -V` with it on any `SHA256SUMS` must
fail. `ci/test-release.sh` and `ci/tests/test_publish.py` use it to check that `ci/publish.sh`
refuses a bad signature. No key is made for these tests and no xOne key is involved.
