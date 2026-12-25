"""aiscrub - strip secrets/PII before pasting into an AI chat, restore them after."""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

__version__ = "0.1.0"
STATE = Path(os.environ.get("AISCRUB_STATE", Path.home() / ".aiscrub" / "last.json"))

PATTERNS: list[tuple[str, re.Pattern]] = [
    ("PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S)),
    ("DISCORD_WEBHOOK", re.compile(r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d{17,20}/[\w\-]{60,}")),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[\w\-]{35}(?![\w\-])")),
    ("GOOGLE_OAUTH_TOKEN", re.compile(r"\bya29\.[\w\-]{50,}")),
    ("HUGGINGFACE_TOKEN", re.compile(r"\bhf_[A-Za-z0-9]{34}\b")),
    ("CLOUDFLARE_CA_KEY", re.compile(r"\bv1\.0-[0-9a-f]{24}-[0-9a-f]{146}\b")),
    ("DIGITALOCEAN_TOKEN", re.compile(r"\bdo[por]_v1_[0-9a-f]{64}\b")),
    ("VAULT_TOKEN", re.compile(r"\bhv[sbr]\.[\w\-]{24,}")),
    ("DATABRICKS_TOKEN", re.compile(r"\bdapi[0-9a-f]{32}(?:-\d)?\b")),
    ("SUPABASE_TOKEN", re.compile(r"\bsbp_[0-9a-f]{40}\b")),
    ("STRIPE_KEY", re.compile(r"\b[sr]k_(?:live|test)_[0-9A-Za-z]{24,}\b")),
    ("STRIPE_WEBHOOK_SECRET", re.compile(r"\bwhsec_[0-9A-Za-z]{32,}\b")),
    ("SHOPIFY_TOKEN", re.compile(r"\bshp(?:at|ca|pa|ss)_[0-9a-fA-F]{32}\b")),
    ("SQUARE_TOKEN", re.compile(r"\bsq0atp-[\w\-]{22}(?![\w\-])")),
    ("GITLAB_TOKEN", re.compile(r"\bglpat-[\w\-]{20,}")),
    ("NPM_TOKEN", re.compile(r"\bnpm_[0-9A-Za-z]{36}\b")),
    ("PYPI_TOKEN", re.compile(r"\bpypi-AgEIcHlwaS5vcmc[\w\-]{50,}")),
    ("RUBYGEMS_KEY", re.compile(r"\brubygems_[0-9a-f]{48}\b")),
    ("DOCKER_TOKEN", re.compile(r"\bdckr_pat_[\w\-]{27}(?![\w\-])")),
    ("NUGET_KEY", re.compile(r"\boy2[a-z0-9]{43}\b")),
    ("TELEGRAM_BOT_TOKEN", re.compile(r"(?<!\d)\d{8,10}:AA[\w\-]{33}(?![\w\-])")),
    ("DISCORD_BOT_TOKEN", re.compile(r"\b[MNO][\w\-]{23,27}\.[\w\-]{6}\.[\w\-]{27,38}(?![\w\-])")),
    ("SENDGRID_KEY", re.compile(r"\bSG\.[\w\-]{22}\.[\w\-]{43}(?![\w\-])")),
    ("TWILIO_KEY", re.compile(r"\bSK[0-9a-f]{32}\b")),
    ("MAILGUN_KEY", re.compile(r"\bkey-[0-9a-f]{32}\b")),
    ("LINEAR_KEY", re.compile(r"\blin_api_[0-9A-Za-z]{40}\b")),
    ("SENTRY_TOKEN", re.compile(r"\bsntrys_[A-Za-z0-9+/=_]{60,}")),
    ("GRAFANA_TOKEN", re.compile(r"\bglsa_[0-9A-Za-z]{32}_[0-9a-f]{8}\b")),
    ("URL_CREDS", re.compile(r"(?<=://)[^\s/:@]+:[^\s/@]+(?=@)")),
    ("AWS_KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GITHUB_TOKEN", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}\b")),
    ("OPENAI_KEY", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_\-]{20,}\b")),
    ("SLACK_TOKEN", re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}\b")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b")),
    ("BEARER", re.compile(r"(?i)(?<=bearer )[A-Za-z0-9._\-~+/]{16,}=*")),
    ("BASIC_AUTH", re.compile(r"(?i)(?<=basic )[A-Za-z0-9+/]{12,}=*")),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")),
    ("IPV4", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")),
    ("PHONE", re.compile(r"(?<!\w)\+\d[\d\s().\-]{8,14}\d(?!\w)")),
]

ASSIGN = re.compile(
    r"""(?ix)
    (\b[\w.\-]*(?:password|passwd|pwd|secret|api[_\-]?key|token|auth)[\w.\-]*\b
     ["']?\s*[:=]\s*)
    (["']?)([^\s"',;]{6,})\2
    """
)
PLACEHOLDER = re.compile(r"<([A-Z_0-9]+)_(\d+)>")


def scrub(text: str, mapping: dict[str, str] | None = None) -> tuple[str, dict[str, str]]:
    """Return (scrubbed_text, mapping placeholder -> original)."""
    mapping = dict(mapping or {})
    reverse = {v: k for k, v in mapping.items()}
    counters: dict[str, int] = {}
    for k in mapping:
        m = PLACEHOLDER.fullmatch(k)
        if m:
            counters[m.group(1)] = max(counters.get(m.group(1), 0), int(m.group(2)))

    def placeholder(label: str, value: str) -> str:
        if value in reverse:
            return reverse[value]
        counters[label] = counters.get(label, 0) + 1
        ph = f"<{label}_{counters[label]}>"
        mapping[ph] = value
        reverse[value] = ph
        return ph

    def assign_sub(m: re.Match) -> str:
        value = m.group(3)
        if PLACEHOLDER.fullmatch(value) or value.lower() in ("bearer", "basic"):
            return m.group(0)
        q = m.group(2)
        return f"{m.group(1)}{q}{placeholder('SECRET', value)}{q}"

    for label, rx in PATTERNS:
        text = rx.sub(lambda m, l=label: placeholder(l, m.group(0)), text)
    text = ASSIGN.sub(assign_sub, text)
    return text, mapping


def restore(text: str, mapping: dict[str, str]) -> str:
    for ph in sorted(mapping, key=len, reverse=True):
        text = text.replace(ph, mapping[ph])
    return text


def save_state(mapping: dict[str, str]) -> None:
    STATE.parent.mkdir(parents=True, exist_ok=True)
    STATE.write_text(json.dumps(mapping, ensure_ascii=False, indent=2))
    try:
        STATE.chmod(0o600)
    except OSError:
        pass


def load_state() -> dict[str, str]:
    try:
        return json.loads(STATE.read_text())
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def _clip_cmds():
    for r, w in [(["pbpaste"], ["pbcopy"]),
                 (["wl-paste"], ["wl-copy"]),
                 (["xclip", "-selection", "clipboard", "-o"], ["xclip", "-selection", "clipboard"]),
                 (["xsel", "-b", "-o"], ["xsel", "-b", "-i"]),
                 (["powershell", "-command", "Get-Clipboard"], ["clip"])]:
        if shutil.which(r[0]) and shutil.which(w[0]):
            return r, w
    return None


def clip_read() -> str:
    cmds = _clip_cmds()
    if not cmds:
        sys.exit("aiscrub: no clipboard tool found (pbcopy, wl-clipboard, xclip, xsel, clip)")
    return subprocess.run(cmds[0], capture_output=True, text=True, check=True).stdout


def clip_write(text: str) -> None:
    cmds = _clip_cmds()
    if not cmds:
        sys.exit("aiscrub: no clipboard tool found")
    subprocess.run(cmds[1], input=text, text=True, check=True)


def _read(args) -> str:
    if args.clipboard:
        return clip_read()
    if args.file:
        return Path(args.file).read_text()
    return sys.stdin.read()


def _write(args, text: str) -> None:
    if args.clipboard:
        clip_write(text)
    else:
        sys.stdout.write(text)


def main(argv=None) -> None:
    p = argparse.ArgumentParser(prog="aiscrub", description=__doc__)
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)
    for name, helptext in [("scrub", "replace secrets/PII with placeholders"),
                           ("restore", "put the original values back")]:
        s = sub.add_parser(name, help=helptext)
        s.add_argument("file", nargs="?", help="input file (default: stdin)")
        s.add_argument("-c", "--clipboard", action="store_true",
                       help="read from and write back to the clipboard")
        if name == "scrub":
            s.add_argument("--keep", action="store_true",
                           help="merge with the previous mapping instead of starting fresh")
    sub.add_parser("show", help="list placeholders from the last scrub (values hidden)")
    args = p.parse_args(argv)

    if args.cmd == "show":
        for ph in load_state():
            print(ph)
        return
    text = _read(args)
    if args.cmd == "scrub":
        out, mapping = scrub(text, load_state() if args.keep else None)
        save_state(mapping)
        _write(args, out)
        kinds: dict[str, int] = {}
        for ph in mapping:
            m = PLACEHOLDER.fullmatch(ph)
            kinds[m.group(1)] = kinds.get(m.group(1), 0) + 1
        summary = ", ".join(f"{n} {k}" for k, n in sorted(kinds.items())) or "nothing found"
        print(f"aiscrub: scrubbed -> {summary}", file=sys.stderr)
    else:
        mapping = load_state()
        if not mapping:
            sys.exit("aiscrub: no saved mapping, run `aiscrub scrub` first")
        _write(args, restore(text, mapping))
        print(f"aiscrub: restored {len(mapping)} value(s)", file=sys.stderr)


if __name__ == "__main__":
    main()
