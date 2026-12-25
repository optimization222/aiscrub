# aiscrub

**Hide secrets before pasting into ChatGPT or Claude, then put them back in the answer.**

One file. Zero dependencies. 100% local.

## Install

```bash
pipx install git+https://github.com/optimization222/aiscrub
```

## Use

Copy your text and hide the secrets:

```bash
aiscrub scrub -c
```

Copy the AI answer and bring them back:

```bash
aiscrub restore -c
```

## What it catches

API keys and tokens from popular services, private keys, passwords, emails, IP addresses and phone numbers.

It is regex-based and can miss things, so check the text before sending. Original values are stored in `~/.aiscrub/last.json`.

MIT
