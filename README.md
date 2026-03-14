# LastPass Vault Py

A clean, Pythonic wrapper for the [LastPass CLI (`lpass`)](https://github.com/lastpass/lastpass-cli).

## Features
- Secure authentication via official CLI.
- List, search, and retrieve passwords programmatically.
- Sync your vault with the server.
- Robust error handling and mock-ready for testing.

## Prerequisites
You must have the LastPass CLI installed:
- **Ubuntu/Debian:** `sudo apt install lastpass-cli`
- **macOS:** `brew install lastpass-cli`

## Installation
```bash
pip install lastpass-vault-py
```

## Quick Start
```python
from lastpass_vault import LastPassVault

vault = LastPassVault()

if not vault.is_logged_in():
    vault.login("user@example.com")

items = vault.list_items()
for item in items:
    print(item['name'])

password = vault.get_password("My Site")
```

## Contributing
See [CONTRIBUTING.md](CONTRIBUTING.md) for details.

## License
Licensed under the GNU General Public License v3 (GPLv3). See [LICENSE](LICENSE) for details.
