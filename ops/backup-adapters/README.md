# Chain-data backup to object storage (#2301)

`xone db backup` and `xone db restore` move a chain-data copy through shell commands that you
choose. The binary links no cloud SDK.

## Back up

1. Stop the node. Make a copy with `xone db copy --datadir /data/xone --to /backup/copy`. A
   signer datadir's custody files (nodekey, keystore, safety records, jwt) are never copied.
2. Copy one adapter file from this directory. Replace `BUCKET` or `CONTAINER`, and check that the
   CLI it uses is logged in.
3. Run `xone db backup --from /backup/copy --to s3.toml`.

Each file is cut into 64 MiB parts (`--part-mb`). Each part is stored once as `parts/<sha256>`.
`MANIFEST.json` is written last. If the upload stops, run the same command again: the parts that
`list` shows are skipped.

## Restore

1. Run `xone db restore --from s3.toml --to /data/new`. The target must be new or empty.
2. Each part is checked against its sha256 before it is written. The rebuilt copy is then checked
   as `xone db verify-copy` does. A changed byte stops the restore.
3. Start a follower with `--datadir /data/new`.

## Adapter file

| Key | Required | What it does |
| --- | --- | --- |
| `put` | yes | Store local file `$FILE` as object `$NAME`. |
| `get` | yes | Fetch object `$NAME` into local file `$FILE`. |
| `list` | no | Print the stored part names, one per line (last path component). Without it, every part is sent again. |

The commands run with `sh -c`. `$FILE` and `$NAME` are environment variables, never pasted into
the command text, so put them in double quotes.
