# ScamLens 🔍

Paste a suspicious message — get a risk score and the exact signals behind it.
English + 中文, 100% on-device, no account, no API key.

Built solo for **ForgeHacks December 2026**, track **AI + Cybersecurity**.

## Try it
Open `index.html` in any browser (or the live GitHub Pages link), click a sample, hit **Analyze message**.

## How it works
A weighted NLP signal model scores 8 fraud patterns — urgency pressure, credential/code requests,
money-transfer requests, suspicious links, authority impersonation, too-good-to-be-true prizes,
secrecy, generic greetings — with combo bonuses (e.g. credentials + link). Every point is
explained in the UI, so it teaches *why* a message is dangerous instead of just blocking it.
Vanilla HTML/CSS/JS, zero dependencies; the message never leaves the page.

## Tests
```bash
node --test test/app.test.js   # 6 tests
```

## Disclosure
Solo student entry, built during the hackathon (Dec 20–27, 2026). An AI assistant (Muse)
helped write code and docs, as the rules allow. No templates or other people's repos.
