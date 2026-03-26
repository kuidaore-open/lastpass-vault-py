"""
lastpass-vault-py usage examples
=================================
Demonstrates the full API against a live lpass installation.

Run with:
    python examples/example.py

You must have the LastPass CLI (lpass) installed and be connected to the
internet for vault sync operations to succeed.

SECURITY NOTES:
- Passwords are never printed.  Where a value is retrieved it is used
  locally and discarded.
- The export example prints only the row count, not the CSV data itself,
  to avoid accidental password disclosure in terminal history.
- getpass.getpass() is used for all interactive password prompts so input
  is not echoed to the terminal.
"""

from lastpass_vault import (
    LastPassVault,
    LastPassError,
    generate_passphrase,
    passphrase_entropy,
    check_passphrase_strength,
    WORDLIST_LARGE,
    WORDLIST_SHORT1,
    WORDLIST_SHORT2,
    SEP_SPACE,
    SEP_SLASH,
    SEP_TILDE,
    SEP_NONE,
    SEP_DASH,
)
import argparse
import getpass
import sys


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def section(title: str) -> None:
    print(f"\n{'=' * 60}")
    print(f"  {title}")
    print('=' * 60)

def ok(msg: str) -> None:
    print(f"  [ok]  {msg}")

def info(msg: str) -> None:
    print(f"  [--]  {msg}")

def warn(msg: str) -> None:
    print(f"  [!!]  {msg}")

def fail(msg: str) -> None:
    print(f"  [XX]  {msg}")


# ---------------------------------------------------------------------------
# Authentication examples
# ---------------------------------------------------------------------------

def demo_login(vault: LastPassVault) -> bool:
    """Log in if not already authenticated."""
    section("Authentication")

    if vault.is_logged_in():
        ok("Already logged in.")
        return True

    info("Not logged in.")
    username = input("  Enter LastPass username (email): ")
    # getpass does not echo the password to the terminal.
    password = getpass.getpass("  Enter master password: ")

    # trust=True marks this device as trusted so MFA is skipped on the next
    # login.  Only pass trust=True when that is the explicit intent.
    if vault.login(username, password):
        ok("Login successful.")
        return True

    fail("Login failed.  Check credentials or MFA status.")
    return False


def demo_passwd(vault: LastPassVault) -> None:
    """Change the master password (interactive — lpass handles the prompts)."""
    section("Change Master Password")
    info("This is fully interactive.  lpass will prompt for old and new passwords.")
    info("Skipping in automated demo — call vault.passwd() to invoke it.")


# ---------------------------------------------------------------------------
# Sync examples
# ---------------------------------------------------------------------------

def demo_sync(vault: LastPassVault) -> None:
    section("Sync")

    # Foreground sync — waits until the cache is up to date.
    if vault.sync():
        ok("Foreground sync complete.")
    else:
        warn("Foreground sync failed (continuing with cached data).")

    # Background sync — returns immediately; lpass continues syncing as a
    # daemon process.
    if vault.sync(background=True):
        ok("Background sync started.")

    # Explicit sync mode: 'now' forces a server round-trip before returning.
    if vault.sync(sync_type="now"):
        ok("sync_type='now' completed.")


# ---------------------------------------------------------------------------
# Listing examples
# ---------------------------------------------------------------------------

def demo_listing(vault: LastPassVault) -> None:
    section("Listing Vault Contents")

    # Basic listing — returns id, name, username for every entry.
    items = vault.list_items()
    info(f"Vault contains {len(items)} items.")
    for item in items[:3]:
        info(f"  [{item['id']}] {item['name']}  (user: {item['username']})")
    if len(items) > 3:
        info(f"  ... and {len(items) - 3} more.")

    # List with last-modification timestamps.
    items_long = vault.list_items(long=True)
    if items_long:
        sample = items_long[0]
        info(f"First item last modified: {sample.get('last_modified', 'n/a')}")

    # List with last-touch timestamps.
    items_touch = vault.list_items(last_touch=True)
    if items_touch:
        sample = items_touch[0]
        info(f"First item last touched:  {sample.get('last_touch', 'n/a')}")

    # List items inside a specific group.
    group = input("\n  Enter a group name to list (leave blank to skip): ").strip()
    if group:
        group_items = vault.list_items(group=group)
        info(f"  Found {len(group_items)} item(s) in group '{group}'.")


# ---------------------------------------------------------------------------
# Search examples
# ---------------------------------------------------------------------------

def demo_search(vault: LastPassVault) -> None:
    section("Searching")

    query = input("  Enter a search term: ").strip()
    if not query:
        info("No query entered — skipping search demo.")
        return

    results = vault.search(query)
    if not results:
        info("No matches found.")
        return

    info(f"Found {len(results)} match(es):")
    for r in results[:5]:
        info(f"  [{r['id']}] {r['name']}")


# ---------------------------------------------------------------------------
# Retrieving item data
# ---------------------------------------------------------------------------

def demo_retrieve(vault: LastPassVault) -> None:
    section("Retrieving Item Data")

    item_id = input("  Enter an item ID or name to inspect (leave blank to skip): ").strip()
    if not item_id:
        info("Skipping retrieve demo.")
        return

    # Password — retrieved but never printed.
    pwd = vault.get_password(item_id)
    if pwd is not None:
        ok(f"Password retrieved for '{item_id}' (not displayed).")
    else:
        warn(f"Could not retrieve password for '{item_id}'.")

    # URL
    url = vault.get_url(item_id)
    if url:
        ok(f"URL: {url}")

    # Notes
    notes = vault.get_notes(item_id)
    if notes:
        ok(f"Notes: {notes[:60]}{'...' if len(notes or '') > 60 else ''}")

    # Custom field
    field_name = input("  Enter a custom field name to retrieve (leave blank to skip): ").strip()
    if field_name:
        value = vault.get_field(item_id, field_name)
        if value is not None:
            ok(f"Field '{field_name}': {value}")
        else:
            warn(f"Field '{field_name}' not found on '{item_id}'.")

    # Full details as a dict
    details = vault.get_item_details(item_id)
    if details:
        ok(f"Full details ({len(details)} field(s)):")
        for k, v in list(details.items())[:5]:
            # Skip printing any value that looks like a password key.
            if "password" in k.lower() or "pass" in k.lower():
                info(f"    {k}: (hidden)")
            else:
                info(f"    {k}: {v}")

    # JSON output — useful for programmatic processing.
    data = vault.get_item_json(item_id)
    if data is not None:
        ok(f"JSON representation has {len(data)} top-level key(s).")


# ---------------------------------------------------------------------------
# Adding and editing entries
# ---------------------------------------------------------------------------

def purge_by_name(vault: LastPassVault, name: str) -> int:
    """Remove all entries matching name by ID (safe even with duplicates).

    lpass rm by name fails when multiple entries share that name.  Using
    the numeric ID avoids that problem and also handles stale duplicates
    left by a previous interrupted run.
    """
    data = vault.get_item_json(name, expand_multi=True)
    if not data:
        return 0
    # get_item_json returns a list of dicts when expand_multi=True.
    entries = data if isinstance(data, list) else [data]
    removed = 0
    for entry in entries:
        entry_id = str(entry.get("id", "")).strip()
        # lpass assigns id=0 to Secure Notes and some other item types;
        # 'lpass rm 0' always fails.  Fall back to removing by name.
        if entry_id and entry_id != "0" and vault.rm(entry_id):
            removed += 1
        elif (not entry_id or entry_id == "0") and vault.rm(name):
            removed += 1
    return removed


def demo_add_and_edit(vault: LastPassVault, keep: bool = False) -> None:
    section("Adding and Editing Entries")

    info("This demo creates a test entry, edits it, then removes it (unless --keep is set).")
    proceed = input("  Proceed? [y/N]: ").strip().lower()
    if proceed != "y":
        info("Skipping add/edit/remove demo.")
        return

    ENTRY_NAME = "lastpass-vault-py/demo-entry"

    # Remove any leftovers from a previous interrupted run before we start,
    # so we don't accumulate duplicate entries.
    n = purge_by_name(vault, ENTRY_NAME)
    if n:
        warn(f"Removed {n} leftover '{ENTRY_NAME}' entry/entries from a prior run.")

    # Build the entry template.  The password is read via getpass so it is
    # never echoed, and the whole template is passed via stdin to lpass —
    # never via command-line arguments.
    demo_password = getpass.getpass("  Enter a demo password for the test entry: ")
    template = (
        f"Username: demo-user\n"
        f"Password: {demo_password}\n"
        f"URL: https://example.com\n"
        f"Notes: Created by lastpass-vault-py demo."
    )

    if vault.add(ENTRY_NAME, template=template):
        ok(f"Entry '{ENTRY_NAME}' created.")
    else:
        fail("Failed to create entry.")
        return

    # Edit built-in fields.  Values are delivered via stdin.
    if vault.edit(ENTRY_NAME, "url", "https://updated.example.com"):
        ok("URL updated.")

    if vault.edit(ENTRY_NAME, "notes", "Updated by lastpass-vault-py demo."):
        ok("Notes updated.")

    # Move the password entry to a different group to demonstrate vault.mv().
    if vault.mv(ENTRY_NAME, "lastpass-vault-py-archive"):
        ok("Entry moved to 'lastpass-vault-py-archive'.")

    if keep:
        info("--keep specified: leaving 'lastpass-vault-py-archive/demo-entry' in the vault.")
    else:
        # Clean up by ID so removal works even if duplicates accumulated.
        n = purge_by_name(vault, "lastpass-vault-py-archive/demo-entry")
        if n:
            ok("Cleaned up 'lastpass-vault-py-archive/demo-entry'.")
        else:
            warn("Could not remove 'lastpass-vault-py-archive/demo-entry' — remove it manually via the LastPass UI.")


# ---------------------------------------------------------------------------
# Password generation
# ---------------------------------------------------------------------------

def demo_generate(vault: LastPassVault, keep: bool = False) -> None:
    section("Password Generation")

    info("Generates a random password for a new vault entry.")
    proceed = input("  Proceed? [y/N]: ").strip().lower()
    if proceed != "y":
        info("Skipping generate demo.")
        return

    entry_name = "lastpass-vault-py/generated-demo"

    # Generate a 24-character password (symbols allowed).
    generated = vault.generate(entry_name, 24, username="demo-user",
                               url="https://generated.example.com")
    if generated is not None:
        ok(f"Password generated and stored in '{entry_name}' (not displayed).")
    else:
        fail("Password generation failed.")
        return

    # Generate an alphanumeric-only password for systems that disallow symbols.
    entry_name_alpha = "lastpass-vault-py/generated-alpha-demo"
    alpha = vault.generate(entry_name_alpha, 20, no_symbols=True)
    if alpha is not None:
        ok(f"Alphanumeric password stored in '{entry_name_alpha}' (not displayed).")

    if keep:
        info("--keep specified: leaving generated entries in the vault.")
    else:
        for name in (entry_name, entry_name_alpha):
            if purge_by_name(vault, name):
                ok(f"Cleaned up '{name}'.")
            else:
                warn(f"Could not remove '{name}' — remove it manually via the LastPass UI.")


# ---------------------------------------------------------------------------
# Passphrase generation and strength assessment
# ---------------------------------------------------------------------------

def demo_passphrase(vault: LastPassVault, keep: bool = False) -> None:
    section("Passphrase Generation and Strength Assessment")

    # --- Basic generation ---------------------------------------------------
    info("Default: 6 words from the EFF large list, dash-separated.")
    phrase = generate_passphrase()
    bits   = passphrase_entropy()
    ok(f"Passphrase generated (not displayed) — {bits:.1f} bits of entropy.")

    # --- Wordlist comparison ------------------------------------------------
    info("")
    info("Wordlist comparison (entropy per word):")
    for name, label in (
        (WORDLIST_LARGE,  "large  (7 776 words, ~12.9 bits/word)"),
        (WORDLIST_SHORT1, "short1 (1 296 words, ~10.3 bits/word)"),
        (WORDLIST_SHORT2, "short2 (1 296 words, unique 3-char prefixes)"),
    ):
        e = passphrase_entropy(num_words=6, wordlist=name)
        info(f"  {label:<45} 6 words = {e:.1f} bits")

    # --- Site-requirement affordances --------------------------------------
    info("")
    info("Meeting common site requirements (uppercase + digit + symbol):")

    # Each option is shown with its entropy cost/benefit.
    configs = [
        dict(num_words=5, capitalize="none",   num_digits=0, num_special=0,
             label="5 words, no extras"),
        dict(num_words=5, capitalize="first",  num_digits=0, num_special=0,
             label="5 words, first word capitalised (deterministic, +0 bits)"),
        dict(num_words=5, capitalize="random", num_digits=0, num_special=0,
             label="5 words, random word capitalised (+log2(5) ≈ 2.3 bits)"),
        dict(num_words=5, capitalize="first",  num_digits=1, num_special=0,
             label="5 words + 1 digit at random position"),
        dict(num_words=5, capitalize="first",  num_digits=1, num_special=1,
             label="5 words + 1 digit + 1 symbol (default symbol set)"),
        dict(num_words=5, capitalize="first",  num_digits=1, num_special=1,
             special_char_set="!@#$",
             label="5 words + 1 digit + 1 symbol (restricted symbol set)"),
    ]

    for cfg in configs:
        label = cfg.pop("label")
        e = passphrase_entropy(**cfg)
        nist = "NIST ok" if e >= 80 else "below 80 bits"
        info(f"  {e:5.1f} bits  [{nist}]  {label}")

    # --- Separator options --------------------------------------------------
    info("")
    info("Separator options — use named constants to avoid conflicts with special chars:")
    info("  Safe with DEFAULT_SPECIAL_CHARS (no overlap): SEP_SPACE, SEP_SLASH, SEP_TILDE, SEP_NONE")
    info("  Conflicts when num_special > 0:               SEP_DASH ('-'), SEP_DOT ('.')")
    for sep, label in (
        (SEP_SPACE, "SEP_SPACE (default)"),
        (SEP_SLASH, "SEP_SLASH"),
        (SEP_TILDE, "SEP_TILDE"),
        (SEP_NONE,  "SEP_NONE"),
        (SEP_DASH,  "SEP_DASH  (no num_special)"),
    ):
        p = generate_passphrase(num_words=4, separator=sep,
                                capitalize="none", num_digits=0, num_special=0)
        # Show length only — never print a real credential in a demo.
        info(f"  {label:<30} length={len(p)} chars")

    # --- Strength assessment ------------------------------------------------
    info("")
    info("Strength assessment for a NIST-compliant configuration:")

    phrase = generate_passphrase(num_words=6, capitalize="first",
                                 num_digits=1, num_special=1)
    bits   = passphrase_entropy(num_words=6, capitalize="first",
                                num_digits=1, num_special=1)
    result = check_passphrase_strength(phrase, entropy_bits=bits)

    ok(f"Entropy : {result.entropy_bits:.1f} bits ({result.entropy_rating})")
    ok(f"NIST compliant (≥80 bits): {result.nist_compliant}")

    if result.zxcvbn_available:
        ok(f"zxcvbn score : {result.zxcvbn_score}/4 ({result.zxcvbn_score_label})")
        if result.zxcvbn_crack_times:
            for scenario, display in result.zxcvbn_crack_times.items():
                info(f"  {scenario:<45} {display}")
        if result.zxcvbn_warning:
            warn(f"zxcvbn warning : {result.zxcvbn_warning}")
        if result.zxcvbn_suggestions:
            for suggestion in result.zxcvbn_suggestions:
                info(f"  suggestion: {suggestion}")
        if result.zxcvbn_note:
            warn(f"Note : {result.zxcvbn_note}")
    else:
        info("zxcvbn not installed — install with: pip install lastpass-vault-py[strength]")

    # --- Store a generated passphrase in the vault -------------------------
    info("")
    proceed = input("  Store a generated passphrase as a vault entry? [y/N]: ").strip().lower()
    if proceed == "y":
        entry_name = "lastpass-vault-py/passphrase-demo"
        phrase = generate_passphrase(num_words=6, capitalize="first",
                                     num_digits=1, num_special=1)
        # The passphrase goes into the template, which is passed via stdin —
        # never via command-line arguments.
        template = (
            f"Username: demo-user\n"
            f"Password: {phrase}\n"
            f"URL: https://example.com\n"
            f"Notes: Generated by lastpass-vault-py passphrase demo."
        )
        if vault.add(entry_name, template=template):
            ok(f"Passphrase stored in '{entry_name}' (not displayed).")
            if keep:
                info("--keep specified: leaving passphrase entry in the vault.")
            elif purge_by_name(vault, entry_name):
                ok(f"Cleaned up '{entry_name}'.")
            else:
                warn(f"Could not remove '{entry_name}' — remove it manually via the LastPass UI.")
        else:
            fail("Failed to store passphrase entry.")


# ---------------------------------------------------------------------------
# Export and import
# ---------------------------------------------------------------------------

def demo_export_import(vault: LastPassVault) -> None:
    section("Export and Import")

    warn("Export contains ALL passwords in plaintext.")
    warn("This demo prints only the row count, not the data.")
    proceed = input("  Proceed with export? [y/N]: ").strip().lower()
    if proceed != "y":
        info("Skipping export/import demo.")
        return

    # Export the full vault.
    csv_data = vault.export()
    if csv_data is None:
        fail("Export failed.")
        return

    row_count = len(csv_data.splitlines()) - 1  # Subtract header row.
    ok(f"Export complete: {row_count} entries.")

    # Export a subset of fields.
    subset = vault.export(fields=["name", "url", "username"])
    if subset:
        ok(f"Subset export (name/url/username): {len(subset.splitlines()) - 1} rows.")

    # Import round-trip: re-import the data we just exported.
    # In a real workflow you would decrypt an encrypted backup at this point.
    proceed_import = input("  Re-import the exported data? [y/N]: ").strip().lower()
    if proceed_import == "y":
        if vault.import_vault(csv_data, keep_dupes=False):
            ok("Import complete.")
        else:
            fail("Import failed.")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(description="lastpass-vault-py demo")
    parser.add_argument(
        "--keep",
        action="store_true",
        help="Skip cleanup so demo entries remain in the vault for inspection.",
    )
    args = parser.parse_args()

    vault = LastPassVault()

    if not demo_login(vault):
        sys.exit(1)

    demo_sync(vault)
    demo_listing(vault)
    demo_search(vault)
    demo_retrieve(vault)
    demo_add_and_edit(vault, keep=args.keep)
    demo_generate(vault, keep=args.keep)
    demo_passphrase(vault, keep=args.keep)
    demo_export_import(vault)

    section("Done")
    ok("All demos complete.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nExiting.")
    except LastPassError as e:
        fail(f"LastPass error: {e}")
        sys.exit(1)
