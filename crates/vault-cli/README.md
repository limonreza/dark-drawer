# vault-cli

Phase 1/2/3 command-line front end for `vault-core` and `vault-media`. It is a
thin client: all keys, validation, manifest/format parsing, media scrubbing,
atomic commits and bundle verification stay in `vault-core`/`vault-media`.

## Secret handling

- Passphrases and recovery words are never accepted as command-line
  arguments. They are read from a hidden terminal prompt (`rpassword`) or, for
  scripted use, from piped stdin, and the returned buffers are zeroized.
- Passphrases are requested twice when creating or changing them.
- Newly generated recovery mnemonics are displayed once on stdout and must be
  confirmed (words 3, 12 and 21) before the header is committed.
- The CLI prints counts, IDs and user-requested names only; it does not log
  paths, secrets or key material.

## Commands

```text
vault-cli create <vault>
vault-cli info <vault> [--use-recovery]
vault-cli list <vault> [--use-recovery]
vault-cli verify-vault <vault> [--use-recovery]

vault-cli create-folder <vault> <name> [--parent <id>] [--use-recovery]
vault-cli move-folder <vault> <folder-id> [--parent <id|root>] [--name <name>] [--use-recovery]
vault-cli import <vault> <file>... [--folder <id>] [--mode-b
    --accept-metadata-warning [--accept-heic-location-data]] [--use-recovery]
vault-cli move-item <vault> <item-id> [--folder <id|root>] [--name <name>] [--use-recovery]
vault-cli delete-items <vault> <item-id>... [--use-recovery]

vault-cli export-item <vault> <item-id> <output> [--use-recovery]
vault-cli export-thumbnail <vault> <item-id> <output> [--use-recovery]
vault-cli export-bundle <vault> <destination> [--format folder|archive|parts]
    [--part-size <bytes>] [--use-recovery]

vault-cli verify-bundle --path <folder-or-archive> [--quick] [--use-recovery]
vault-cli verify-bundle --parts <part>... [--quick] [--use-recovery]
vault-cli import-bundle <destination> --path <folder-or-archive> [--use-recovery]
vault-cli import-bundle <destination> --parts <part>... [--use-recovery]

vault-cli change-passphrase <vault>
vault-cli reset-passphrase <vault>
vault-cli rotate-recovery <vault> [--use-recovery]

vault-cli gc <vault> [--use-recovery]
vault-cli quarantine <vault> [--use-recovery]
vault-cli purge-quarantine <vault> [--use-recovery]
```

- `import` detects media by magic bytes. Mode A is the default: metadata is
  scrubbed and the file fails closed with a plain-language error if it cannot
  be scrubbed safely. `--mode-b` explicitly preserves original bytes and
  requires `--accept-metadata-warning`; HEIC/HEIF/AVIF additionally require
  `--accept-heic-location-data` after the dedicated location-data warning.
  Mode B MIME type and kind fall back to `application/octet-stream`/`other`
  when no type is known.
- `export-item` and `export-thumbnail` create a new explicit destination and
  never overwrite an existing file; a failed export removes only the new file.
- `verify-bundle --quick` performs structural/unkeyed checks and always prints
  the non-tamper-proof, not-unlocked warning. Full verification and import
  require a credential.
- `--parts` takes explicitly selected part files; the CLI never scans sibling
  directories for parts.
- `purge-quarantine` prints the quarantine report and requires typing `DELETE`.
- Passphrase change/reset and recovery rotation print the old-copy credential
  caveats required by `FORMAT.md`.
