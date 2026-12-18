# Testing KeyVault

Run these commands from the project folder after the first launch. The tests use temporary databases and made-up logins.

## Server

```sh
.venv/bin/python -m unittest discover -s tests -v
```

The suite starts real HTTP and HTTPS servers on loopback. The HTTPS test creates a temporary certificate and trusts it only inside the test. Without the `openssl` command, that test is skipped.

The storage tests change encrypted bytes, swap two records, restore a backup and check that one vault can’t read or change another. A concurrency test sends 16 edits against the same revision. Exactly one should succeed.

## Browser

Playwright is only needed for these tests. Chromium copies a generated test password, so save anything you need from the clipboard first.

```sh
.venv/bin/python -m pip install playwright==1.62.0
.venv/bin/python -m playwright install chromium firefox webkit
.venv/bin/python -m tests.browser_flow chromium
.venv/bin/python -m tests.browser_flow firefox
.venv/bin/python -m tests.browser_flow webkit
```

Each run creates two vaults, one at each window width. It checks the forms, generator, search, editing, deletion, lock and recovery from a failed list request. It drops a reply after a successful save, retries the save and checks for duplicates. It also keeps two tabs open so one can try to overwrite an edit or copy a deleted login.

## Local checks on 18 December 2026

On an Intel Mac running macOS 15.7.7 and Python 3.14.6, all 41 server tests passed, including HTTPS. The browser flow passed at 1350 and 390 CSS pixels in Chromium 151, Firefox 153 and WebKit 26.5.

At 320 pixels, all three engines kept two accounts separate and saved a password containing 512 emoji without cutting it short. In each run, a refresh and an explicit lock removed the corresponding token from the server. A browser crash can interrupt that request, so the server also expires idle sessions.

A separate run in installed Chrome 158 used `sh start.sh` in a fresh folder. It saved two logins, restarted with package downloads disabled, restored a backup and checked that a damaged login didn’t hide the intact one. The app made no off-device browser requests during that run.

For a compatibility check, the first release created two vaults with ten entries. All fields survived the upgrade. Its pinned `cryptography` 50.0.0 wheel was unavailable for this Mac, so the check used 48.0.1 with the original source. The current release ran with its pinned dependencies.

The expiry tests use simulated time. Clipboard success and denied access were tested in Chromium. The narrow windows were desktop browsers. Native Safari, phones, Windows and Linux weren’t tested in this run.
