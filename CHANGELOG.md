# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [0.3.0] - 2026-03-28

### Removed
- **Passphrase generation** (`generate_passphrase`, `passphrase_entropy`,
  `check_passphrase_strength`, `PassphraseStrength`, all separator/wordlist
  constants) — these were not part of the `lpass` CLI and do not belong in a
  wrapper library. Applications that need passphrase generation should implement
  it directly using `secrets.choice` and an EFF wordlist.
- Bundled EFF Diceware wordlists (`src/lastpass_vault/wordlists/`).
- `strength` optional dependency (`zxcvbn`) and `zxcvbn` dev dependency.
- `tests/test_passphrase.py`.

---

## [0.2.5] - 2026-03-25

### Changed
- Security hardening throughout: all values (passwords, CSV data, templates)
  delivered to `lpass` via `stdin`, never via command-line arguments, to
  prevent secrets appearing in process listings (`ps`, `/proc`).
- `edit()` — field value is now always passed via `stdin` regardless of field
  type; `--field=<name>` embedded in a single argv token to prevent flag
  injection through field names containing whitespace or special characters.
- `get_field()` — field name embedded as `--field=<name>` in one token for the
  same reason.
- `login()` now emits a `logging.WARNING` when `plaintext_key=True` is
  requested, describing the security trade-off.
- `generate()` raises `ValueError` immediately for non-positive `length`
  instead of delegating to `lpass`.
- `list_items()` rewritten to use a pipe-delimited custom `--format` string
  (`%ai|%an|%au`) rather than parsing free-form `lpass ls` output; malformed
  lines are silently skipped rather than raising.
- `sync()` accepts an explicit `sync_type` parameter (`"auto"`, `"now"`,
  `"no"`) validated before the subprocess call.
- All mutating methods (`add`, `edit`, `mv`, `rm`, `duplicate`, `generate`,
  `export`, `import_vault`) accept an optional `sync` parameter.
- `get_item_json()` accepts `sync` and `expand_multi` parameters.

### Added
- `passwd()` — wrapper for `lpass passwd`; interaction is fully delegated to
  the `lpass` binary so no password value passes through this library.
- `list_items(long=True)` — includes `last_modified` (GMT) in each result.
- `list_items(last_touch=True)` — includes `last_touch` (GMT) in each result.
- `get_field(item, field_name)` — retrieve a named custom field value.
- `get_item_json()` — full item data as parsed JSON.
- `get_item_details()` — full item data as a `key: value` dict (from
  `lpass show --all`).
- `duplicate()` — clone a vault entry with a new unique ID.
- `_validate_sync()` — shared validator for the `sync` parameter.
- Comprehensive pytest suite: `test_run_command_no_shell`,
  `test_run_command_passes_input_data_via_stdin`, all `edit` field variants,
  malformed-line handling for `list_items`, `get_item_json` error paths.

### Fixed
- `list_items()` no longer silently returns wrong data when `lpass ls` output
  contains ANSI colour codes or header lines; the custom format string avoids
  both problems.

---

## [0.2.0] - 2026-03-14

### Added
- **Passphrase generation** (`generate_passphrase`) using the three EFF
  Diceware wordlists (large, short1, short2), bundled under
  `src/lastpass_vault/wordlists/`. All randomness uses `secrets.choice` /
  `secrets.randbelow` (CSPRNG); the `random` module is never imported.
- **Entropy calculation** (`passphrase_entropy`) — mathematically precise
  bit-count for any combination of words, digits, special characters, and
  capitalisation mode.
- **Strength assessment** (`check_passphrase_strength`, `PassphraseStrength`)
  — combines mathematical entropy with optional `zxcvbn` pattern-based
  analysis. zxcvbn is an optional dependency (`pip install
  lastpass-vault-py[strength]`); the core library has no hard dependency on it.
- Separator constants (`SEP_SPACE`, `SEP_SLASH`, `SEP_TILDE`, `SEP_NONE`,
  `SEP_DASH`, `SEP_DOT`) and `SAFE_SEPARATORS` frozenset to guard against
  separator/special-character conflicts.
- Conflict detection in `generate_passphrase`: raises `ValueError` when
  `separator` shares characters with `special_char_set` and `num_special > 0`.
- Wordlist constants (`WORDLIST_LARGE`, `WORDLIST_SHORT1`, `WORDLIST_SHORT2`)
  and `DEFAULT_SPECIAL_CHARS` exposed at the package level.
- `PassphraseStrength` dataclass (frozen) — fields: `entropy_bits`,
  `entropy_rating`, `nist_compliant`, `zxcvbn_available`, `zxcvbn_score`,
  `zxcvbn_score_label`, `zxcvbn_crack_times`, `zxcvbn_warning`,
  `zxcvbn_suggestions`, `zxcvbn_note`.
- **Mutating vault operations**: `add()`, `edit()`, `mv()`, `rm()`,
  `duplicate()`.
- **Password generation**: `generate()` — wraps `lpass generate`; returns the
  generated password string (never prints it).
- **Vault backup/restore**: `export()` returns a plaintext CSV string;
  `import_vault()` accepts a CSV string via stdin.
- `NOTICE` file with full third-party license texts for the bundled EFF
  wordlists and the optional `zxcvbn` dependency.
- Full pytest suite for the passphrase module (`tests/test_passphrase.py`).
- Extended example script (`examples/example.py`) demonstrating all new APIs,
  including passphrase generation, strength assessment, add/edit/remove
  round-trip, and export/import.

### Changed
- `[project.optional-dependencies]` in `pyproject.toml`: `strength = ["zxcvbn"]`
  extra added; `zxcvbn` moved from `dependencies` to `dev` extra so it is not
  a mandatory install.
- `README.md` expanded with passphrase generation quick-start and strength
  assessment examples.

---

## [0.1.0] - 2026-03-14

### Added
- Initial implementation of `LastPassVault` class.
- Support for login, logout, sync, list, show, and search operations.
- Full pytest suite with mock support.
- Project restructuring into a distributable Python package.
- Documentation: README, CHANGELOG, and CONTRIBUTING guides.

---

## Known Limitations of the `lpass` CLI

This library is a thin wrapper around the LastPass CLI (`lpass`). Everything
it can do is bounded by what `lpass` supports. The limitations below are
inherent to `lpass` and cannot be worked around inside this library.

### Installation and platform

- **`lpass` must be installed separately.** This package does not bundle or
  vendor the CLI binary. Install via your system package manager
  (`apt install lastpass-cli`, `brew install lastpass-cli`).
- **Windows is not supported.** The LastPass CLI has no official Windows build.
  Linux and macOS are the supported platforms.
- **`lpass` CLI maintenance status.** The LastPass CLI is a community-maintained
  project. It may lag behind LastPass API or feature changes, and is not
  officially supported by LastPass/GoTo Technologies.

### Authentication

- **MFA prompts cannot be scripted.** When multi-factor authentication is
  required, `lpass` opens an interactive prompt via pinentry or the terminal.
  There is no programmatic way to supply an MFA code through this library.
- **`plaintext_key=True` stores the vault decryption key on disk.** Any process
  or user with read access to `~/.lpass` (or `$LPASS_HOME`) can read the key.
  Use only in tightly controlled, automated environments with no safer
  alternative.
- **`passwd()` is fully interactive.** `lpass passwd` prompts for the current
  and new master password via pinentry or stdin. There is no way to supply
  these values programmatically; calling `passwd()` in a non-interactive context
  will hang or fail.
- **Sessions expire.** A previously authenticated session may expire while a
  long-running process is active. Call `is_logged_in()` before sensitive
  operations in daemons or long-running scripts.

### Item lookup and naming

- **Name-based lookups fail when multiple entries share the same name.**
  `lpass show`, `lpass edit`, `lpass rm`, and `lpass mv` all exit with an error
  when more than one vault entry matches the provided name. Use the numeric ID
  (available from `list_items()`) for unambiguous operations, or pass
  `expand_multi=True` to `get_item_json()` to retrieve all matches at once.
- **`lpass rm 0` always fails.** Certain item types — most notably Secure Notes
  — are assigned `id=0` by `lpass`. Attempting `rm("0")` will produce an error
  from `lpass`. Fall back to name-based removal for these items (see
  `examples/example.py` → `purge_by_name` for a defensive pattern).
- **`get_item_details()` may mis-parse values containing colons.** The method
  splits on the first `":"` in each line. If a field value itself contains a
  colon (e.g. a URL in the Notes field), only the text before the first colon
  is captured as the value. Use `get_item_json()` for reliable structured data.

### Editing

- **Custom fields can only be edited on Secure Notes.** `lpass edit --field=<name>`
  is only honoured for Secure Note entries. Calling `edit()` with a custom
  field name against a regular password entry will return an error from `lpass`.
  Built-in fields (`username`, `password`, `url`, `notes`, `name`) work for all
  entry types.

### Sync and network

- **Operations run against a local cache by default.** Unless `sync="now"` is
  specified (or `sync()` is called first), `lpass` reads from and writes to a
  local vault cache. Changes made on other clients may not be reflected
  immediately, and writes may not reach the server until the next sync.
- **Background sync offers no completion signal.** `sync(background=True)` starts
  a background `lpass` daemon and returns immediately. There is no callback or
  event to indicate when the sync has finished.

### Security considerations

- **The clipboard is not a secure channel.** `generate(clip=True)` copies the
  generated password to the system clipboard. Other applications and processes
  running under the same user can read the clipboard. Prefer retrieving
  passwords programmatically over the clipboard where possible.
- **`export()` returns all passwords in plaintext.** The CSV string contains
  every credential in the vault. Never log it, write it to unencrypted storage,
  or transmit it over an unencrypted channel. Pipe it through `gpg` or an
  equivalent if it must be stored on disk.

### Unsupported `lpass` features

The following `lpass` subcommands are not yet wrapped by this library:

| `lpass` command       | Notes                                              |
|-----------------------|----------------------------------------------------|
| `lpass share`         | Shared folder management                           |
| `lpass show --clip`   | Copy a field to clipboard                          |
| `lpass show --attach` | Download file attachments                          |
| `lpass add --attach`  | Upload file attachments                            |
| `lpass show --all --sync=now` (batch) | Bulk structured retrieval          |

Contributions adding wrappers for these are welcome — see `CONTRIBUTING.md`.
