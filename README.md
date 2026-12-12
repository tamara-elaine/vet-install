# vet-install

Check code before you install or run it. Built for the new habit of pulling in agent skills, MCP servers, npm and pip packages and random GitHub repos.

It never executes anything it inspects. It is a static scan.

```
python3 vet-install.py github:owner/repo
python3 vet-install.py npm:package
python3 vet-install.py pip:package
python3 vet-install.py ./some/local/dir
```

Verdicts and exit codes:

- PASS (0): none of the built-in patterns matched in the files it could read
- REVIEW (1): read each reason, install only if you can explain every one
- BLOCK (2): do not install
- exit 3: the tool could not run (missing `gh`, `npm`, network). Nothing was vetted.

## What it looks for

BLOCK: pipe-to-shell installs, base64-decoded code run through eval or a shell, crypto miners, reverse shells, reading browser logins, the macOS keychain, SSH keys or 1Password secrets, and sending data to throwaway webhook sites.

REVIEW: shell execution, dynamic eval, background-job installs, shell startup edits, admin rights, large encoded blobs, raw sockets.

Repos are cloned shallow with git hooks off. npm packages are fetched with scripts disabled. PyPI packages are downloaded directly and unpacked, never installed.

## Trust list

Owners in `~/.config/vet-install/trusted-owners.txt` (one per line, or set `VET_INSTALL_TRUSTED` pointing at that file) skip the "not a known source" warning. So do repos with 500+ stars and 90+ days of age. That only removes one REVIEW reason. Stars can be faked, so it is a hint, not trust.

## Known limits

- Needs Python 3.11.4 or newer (safe archive extraction).
- Only common code and config extensions are scanned (py, js, ts, sh, json, yaml, toml, plist and similar), plus files with no extension. PHP, C, HTML and text files are not.
- npm names must be plain registry names or `@scope/name`; GitHub shorthand is rejected.
- It reads code files. Markdown, such as a skill's `SKILL.md`, is not scanned, so prompt-injection text in a skill is not detected. Read those yourself.
- Files over 1.5 MB or unreadable are reported as REVIEW, not skipped silently. Test and docs folders are scanned like everything else.
- A hostile git configuration on your own machine (LFS or filter drivers) can still run during `git clone`.
- Static pattern matching catches the lazy attacks, not a determined one. A PASS is not a guarantee.
- It flags its own source, because the rules contain the patterns it hunts for. Run it on `tests/bad-fixture` to see a real BLOCK.

MIT license.

---
Built by [Tamara Ashworth](https://tamaraashworth.com).
