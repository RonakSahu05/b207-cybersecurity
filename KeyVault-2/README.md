# KeyVault

A local password manager built with Flask and SQLite. It runs on your computer, opens in a browser and keeps your logins in one encrypted database. There’s no sync service or browser extension.

**Use test credentials.** KeyVault is a personal project and hasn’t had an independent security audit.

![A KeyVault search bar above four example logins](docs/vault.png)

## Run it

You’ll need Python 3.11 or newer. On macOS or Linux, open Terminal in this folder and run

```sh
sh start.sh
```

The first run downloads the dependencies into `.venv` and creates an empty vault database. Later starts work offline while the requirements stay the same.

Open [127.0.0.1:8765](http://127.0.0.1:8765) and choose **Create a new vault**. Use a short name and a unique passphrase of at least 15 characters. There’s no password reset. Leave Terminal open while you work. Press **Ctrl+C** there to stop the server.

<details>
<summary>Windows PowerShell</summary>

With Python 3.12 installed, run these commands in the project folder.

```powershell
py -3.12 -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe -m vault
```

</details>

## Try it

1. Choose **Add login**. Enter a service and username, then click **Generate**. Pick a length, choose **Use password** and save.
2. Search for the username. Open the result, reveal the password, add a note and save again.
3. Lock the vault and restart the server. Unlock it and check that the note is still there.

The copy button puts a password on your system clipboard. Locking the vault doesn’t clear it. Each tab locks on refresh, after ten minutes without a successful vault request, or after eight hours in total. Typing and searching stay in the tab, so save before stepping away.

## Backups and upgrades

The file is `instance/vault.sqlite3`. Each copy of the project has its own database. If the list looks empty after an upgrade, check which folder you started.

Stop the server before copying the file. Keep a backup in private storage. To restore it, put a copy in the `instance` folder of a fresh checkout and run `sh start.sh`. Check a few logins before retiring the old copy. Never overwrite a working database or share it in an issue.

## Security

[Argon2id](vault/crypto.py) derives a key from the master password and a random salt. That key unlocks a separate, random vault key. AES-256-GCM protects the service, username, password and notes together. The vault name, record IDs, count and approximate sizes stay visible.

A copied database allows offline guesses. A person with file access can delete records or restore older versions. The server holds unlocked keys in memory. A compromised browser, extension or computer can still read a password.

KeyVault listens only on `127.0.0.1` and uses plain HTTP by default. Keep it local. Don’t forward the port or run it on a public server.

For HTTPS, put a trusted certificate for `127.0.0.1` in `instance/localhost.pem` and the matching unencrypted private key in `instance/localhost-key.pem`. Restrict access to the key and restart. Use the HTTPS address printed in Terminal. Don’t bypass certificate warnings.

## Tests

```sh
.venv/bin/python -m unittest discover -s tests -v
```

See the [browser tests and local results](docs/testing.md) or the [illustrated guide](docs/KeyVault-guide.pdf).
