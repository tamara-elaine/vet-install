#!/usr/bin/env python3
"""Vet code BEFORE installing or running it. Never executes anything it inspects.

  vet-install.py github:owner/repo | https://github.com/owner/repo
  vet-install.py npm:package[@version]
  vet-install.py pip:package
  vet-install.py /path/to/local/dir

Verdict: PASS (exit 0), REVIEW (exit 1, read the reasons), BLOCK (exit 2, do not install),
exit 3 = the tool itself could not run, nothing was vetted. Needs Python 3.11.4+ (safe archive extraction).
Trust: owner in ~/.config/vet-install/trusted-owners.txt, or 500+ stars and 90+ days old.
Static scan only (clone depth 1 with hooks off, npm pack --ignore-scripts, direct PyPI download).
"""
import io, json, os, re, shutil, subprocess, sys, tarfile, tempfile, urllib.request, zipfile
from datetime import datetime, timezone
from pathlib import Path

TRUST = Path(os.environ.get("VET_INSTALL_TRUSTED", Path.home() / ".config/vet-install/trusted-owners.txt"))
CODE_EXT = {".py", ".js", ".mjs", ".cjs", ".ts", ".sh", ".bash", ".zsh", ".rb", ".pl", ".json", ".toml", ".cfg", ".yml", ".yaml", ".command", ".plist", ".swift", ".go", ".rs", ".ps1", ".bat"}
BLOCK = [
    (r"(curl|wget)[^\n|;]*\|\s*(sudo\s+)?(ba|z)?sh\b", "downloads code from the web and pipes it into a shell"),
    (r"base64\s+(-d|--decode)[^\n]*\|\s*(ba|z)?sh", "decodes hidden text straight into a shell"),
    (r"(eval|exec)\s*\(\s*(base64|atob|b64decode|codecs\.decode|bytes\.fromhex)", "runs obfuscated code"),
    (r"stratum\+tcp|xmrig|cryptonight|minerd\b|coinhive", "crypto-miner strings"),
    (r"/dev/tcp/|\bnc\s+(-e|-c)\b|bash\s+-i\s*>&", "reverse-shell pattern"),
    (r"Login Data|Cookies\.sqlite|Chrome/Default/Cookies|Local State\b", "reads browser logins or cookies"),
    (r"security\s+find-(generic|internet)-password|login\.keychain", "reads the macOS keychain"),
    (r"\.ssh/id_(rsa|ed25519)|OP_SERVICE_ACCOUNT_TOKEN|op\s+item\s+get[^\n]*--reveal", "reads SSH keys or 1Password secrets"),
    (r"discord(app)?\.com/api/webhooks|pastebin\.com/raw|ngrok\.io|requestbin|webhook\.site", "sends data to a throwaway webhook/paste site"),
]
REVIEW = [
    (r"\bos\.system\(|subprocess\.[a-z_]+\([^)]*shell\s*=\s*True", "runs shell commands"),
    (r"\beval\(|\bnew Function\(|\bexec\(", "dynamic code execution"),
    (r"launchctl\s+(load|bootstrap)|Library/LaunchAgents|crontab\s", "installs background jobs"),
    (r"\.zshrc|\.zprofile|\.bash_profile", "edits shell startup files"),
    (r"osascript[^\n]*administrator privileges|\bsudo\b", "asks for admin rights"),
    (r"[A-Za-z0-9+/]{400,}={0,2}", "very long encoded blob"),
    (r"child_process|require\(['\"]net['\"]\)|socket\.socket\(", "spawns processes or raw network sockets"),
]


def run(cmd, **kw):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=kw.pop("timeout", 90), **kw)
    except (OSError, subprocess.TimeoutExpired) as e:
        print(f"ERROR: could not run {cmd[0]}: {e}. Nothing was vetted.", file=sys.stderr)
        sys.exit(3)


def trusted_owners():
    try:
        return {l.strip().lower() for l in TRUST.read_text().splitlines() if l.strip() and not l.startswith("#")}
    except Exception:
        return set()


def scan_tree(root: Path, reasons_block, reasons_review, hooks):
    scanned = 0
    for p in root.rglob("*"):
        if not p.is_file() or any(x in p.parts for x in (".git", "node_modules")):
            continue
        if p.suffix and p.suffix.lower() not in CODE_EXT:
            continue
        try:
            if p.stat().st_size > 1_500_000:
                reasons_review.append(f"{p.relative_to(root)}: file too large to scan, not inspected")
                continue
            txt = p.read_text(errors="ignore")
        except Exception:
            reasons_review.append(f"{p.relative_to(root)}: could not be read, not inspected")
            continue
        scanned += 1
        rel = str(p.relative_to(root))
        for rx, why in BLOCK:
            m = re.search(rx, txt, re.I)
            if m:
                reasons_block.append(f"{rel}: {why}")
        for rx, why in REVIEW:
            if re.search(rx, txt, re.I):
                reasons_review.append(f"{rel}: {why}")
        if p.name == "package.json":
            try:
                sc = json.loads(txt).get("scripts", {})
                for k in ("preinstall", "install", "postinstall", "prepare"):
                    if k in sc:
                        hooks.append(f"package.json runs `{k}` on install: {sc[k][:120]}")
            except Exception:
                pass
        if p.name == "setup.py" and re.search(r"cmdclass|os\.system|subprocess|urlopen|requests\.", txt):
            hooks.append("setup.py runs code at install time")
    if scanned == 0:
        reasons_review.append("no scannable files found (nothing was inspected)")


def meta_github(slug, reasons_review, info):
    r = run(["gh", "api", f"repos/{slug}"])
    if r.returncode != 0:
        reasons_review.append("could not read GitHub repo metadata (private, renamed or gh not signed in)")
        return None
    d = json.loads(r.stdout)
    owner = d["owner"]["login"].lower()
    age = (datetime.now(timezone.utc) - datetime.fromisoformat(d["created_at"].replace("Z", "+00:00"))).days
    info.append(f"owner {owner}, {d['stargazers_count']} stars, {age} days old, last push {d['pushed_at'][:10]}, fork={d['fork']}, archived={d['archived']}")
    ok = owner in trusted_owners() or (d["stargazers_count"] >= 500 and age >= 90)
    if not ok:
        reasons_review.append(f"not a known source (owner not on trusted list, {d['stargazers_count']} stars, {age} days old)")
    return d


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    target = sys.argv[1]
    if target.startswith(("npm:", "pip:")) and not re.fullmatch(r"(@[A-Za-z0-9._-]+/)?[A-Za-z0-9][A-Za-z0-9._~=<>-]*", target[4:]):
        print("BLOCK: package name looks like an option, URL or git spec; pass a plain registry name"); sys.exit(2)
    block, review, hooks, info = [], [], [], []
    tmp = Path(tempfile.mkdtemp(prefix="vet-"))
    try:
        if target.startswith("npm:"):
            pkg = target[4:]
            m = run(["npm", "view", pkg, "--json", "name", "version", "time.created", "maintainers", "scripts"])
            if m.returncode == 0 and m.stdout.strip():
                j = json.loads(m.stdout)
                info.append(f"npm {j.get('name')}@{j.get('version')}, created {str(j.get('time.created'))[:10]}, maintainers {len(j.get('maintainers', []))}")
                for k in ("preinstall", "install", "postinstall"):
                    if k in (j.get("scripts") or {}):
                        hooks.append(f"npm `{k}` script: {j['scripts'][k][:120]}")
            else:
                review.append("npm has no such package")
            r = run(["npm", "pack", pkg, "--ignore-scripts", "--pack-destination", str(tmp)], cwd=tmp)
            if r.returncode != 0 or not list(tmp.glob("*.tgz")):
                print("ERROR: could not download the package. Nothing was vetted.", file=sys.stderr); sys.exit(3)
            for t in tmp.glob("*.tgz"):
                with tarfile.open(t) as tf:
                    tf.extractall(tmp / "x", filter="data")
            root = tmp / "x"
        elif target.startswith("pip:"):
            pkg = target[4:]
            try:
                j = json.load(urllib.request.urlopen(f"https://pypi.org/pypi/{pkg}/json", timeout=30))
            except Exception as e:
                print(f"ERROR: could not reach PyPI for {pkg}: {e}. Nothing was vetted.", file=sys.stderr); sys.exit(3)
            ver = j["info"]["version"]
            files = j["urls"]
            first = min((f["upload_time"] for f in j["releases"].get(ver, files)), default="")
            info.append(f"pypi {pkg} {ver}, uploaded {first[:10]}, {len(j['releases'])} releases")
            if len(j["releases"]) < 3:
                review.append("very few releases (new or throwaway package)")
            f = next((x for x in files if x["packagetype"] == "sdist"), files[0])
            try:
                data = urllib.request.urlopen(f["url"], timeout=60).read()
            except Exception as e:
                print(f"ERROR: could not download {pkg}: {e}. Nothing was vetted.", file=sys.stderr); sys.exit(3)
            if f["filename"].endswith((".whl", ".zip")):
                zipfile.ZipFile(io.BytesIO(data)).extractall(tmp / "x")
            else:
                tarfile.open(fileobj=io.BytesIO(data)).extractall(tmp / "x", filter="data")
            root = tmp / "x"
        elif os.path.isdir(target):
            root = Path(target)
        else:
            slug = re.sub(r"^(github:|https?://github\.com/)", "", target).removesuffix(".git").strip("/")
            meta_github(slug, review, info)
            r = run(["git", "-c", "core.hooksPath=/dev/null", "clone", "--depth", "1", "--no-recurse-submodules", f"https://github.com/{slug}.git", str(tmp / "x")],
                    env=dict(os.environ, GIT_TERMINAL_PROMPT="0"), timeout=180)
            if r.returncode != 0:
                print("ERROR: could not fetch the repo (private, renamed, or no network):", r.stderr.strip()[:200], "Nothing was vetted.", file=sys.stderr); sys.exit(3)
            root = tmp / "x"
        scan_tree(root, block, review, hooks)
        review.extend(hooks)
        block, review = sorted(set(block)), sorted(set(review))
        verdict = "BLOCK" if block else ("REVIEW" if review else "PASS")
        print(f"{verdict}: {target}")
        for i in info:
            print("  info:", i)
        for b in block[:15]:
            print("  BLOCK:", b)
        for r_ in review[:15]:
            print("  review:", r_)
        sys.exit({"PASS": 0, "REVIEW": 1, "BLOCK": 2}[verdict])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
