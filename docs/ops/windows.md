# Native Windows node and IPC

`ci/release-windows.sh` builds `x86_64-pc-windows-msvc` when run on a Windows host with the pinned 1.100.1 toolchain. This change does not add a GitHub Actions workflow.

On Linux this script only documents the target and exits 1: it must not emit a pretended Windows artifact.

## Checklist (operator)

1. On Windows (MSVC), with rust-toolchain 1.100.1:

   ```
   ci/release-windows.sh
   ```

   The script sets `AWS_LC_SYS_PREBUILT_NASM=1`, so NASM is not needed (`aws-lc-sys` uses its prebuilt objects). If you build by hand, set the same variable or install NASM.

   This writes `dist/xone-<version>-windows-x64.zip` and a SHA256 file.

2. `xone version` must print the same `xone/v…` stamp as the musl Linux build of the same commit.
3. Confirm IPC: start the node with `--ipcpath \\.\pipe\xone.ipc` (or the default pipe) and attach with `xone attach --ipcpath ...`. A failed pipe bind or attach is a release blocker.
4. Compare a short fixture / t8n root to the Linux musl binary of the same commit.
5. Sign and publish the zip with the same release key used for musl assets. Record the digest; do not invent one here.

A Windows host is required for the live qualification rows. Cross-compilation from Linux, if used for a dry run, is not a substitute for those rows.
