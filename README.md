# PHISHLENS

**Read a link the way a machine does.**
A private, in-browser URL threat inspector for phishing triage.

**Use it: https://apt-6.github.io/phishlens/**

[![validate](https://github.com/apt-6/phishlens/actions/workflows/validate.yml/badge.svg)](https://github.com/apt-6/phishlens/actions/workflows/validate.yml)
[![license: MIT](https://img.shields.io/badge/license-MIT-d9a441)](#license)
[![site: live](https://img.shields.io/badge/site-live-54e3a1)](https://apt-6.github.io/phishlens/)
[![release](https://img.shields.io/github/v/release/apt-6/phishlens?color=d9a441)](https://github.com/apt-6/phishlens/releases)

![PHISHLENS](docs/assets/og.png)

## Why

A URL is the only part of a phishing email you can inspect without clicking it,
and it is deliberately hard to read: `https://paypal.com.secure-login.example`
has nothing to do with PayPal. PHISHLENS splits an address into its actual
parts, decodes lookalike hosts, and explains each signal in one sentence.

It never fetches the URL you paste. That means it cannot be used to probe
internal hosts, and an attacker is never tipped off by the inspection.

Paste something like
`https://paypal.com.secure-login.example/verify?token=1` and the page shows why
that host is not PayPal, which label actually decides the destination, and what
each flag contributed to the score.

## Features

- **Anatomy view** of scheme, userinfo, host, registrable domain, port, path,
  query and fragment, colour-coded.
- **Host chain** showing which labels actually decide the destination.
- **Lookalike decoding**: punycode (`xn--`) is decoded, confusable characters
  are mapped to their Latin skeleton, and mixed-alphabet hosts are flagged.
- **30+ explainable signals**: scheme abuse, userinfo tricks, IP and numeric
  hosts, non-standard ports, deep subdomains, high-abuse TLDs, shorteners,
  brand names outside the registrable domain, typosquats (edit distance),
  executable downloads, redirect and nested-URL parameters, invisible and
  bidirectional characters, credential-themed paths and more.
- **0–100 score** with four verdict bands: clean, caution, suspicious, danger.
- **Batch mode**: paste a list, get a sorted table, export CSV or JSON.
- **Mobile-first**, installable as a PWA, works offline after the first load.
- **Zero dependencies, zero network, zero storage.** No cookies, no analytics,
  no third-party fonts.

## How the score works

Every signal has a severity. The score is the sum of the weights, capped:

| Severity | Weight |
| --- | ---: |
| critical | 40 |
| high | 25 |
| medium | 15 |
| low | 5 |

`javascript:`-style schemes are floored at 80. Bands: 0–19 clean, 20–44
caution, 45–69 suspicious, 70–100 danger.

## What it is not

There is no reputation database, certificate check or page-content analysis.
A clean score means "no structural red flags", not "safe". It is one input next
to your own judgement.

## Development

No framework, no bundler, no runtime dependencies.

```bash
# unit tests (Node 18+) for the pure engine
node tests/core.test.js

# static checks: assets, manifest, CSP, icons, DOM wiring, offline guarantees
python3 scripts/check_site.py

# serve the site exactly as Pages does
python3 -m http.server 8080 --directory docs
# → http://localhost:8080/

# redraw the brand assets (needs Pillow and DejaVu fonts)
python3 scripts/make_brand.py
```

- `docs/assets/core.js` — pure analysis: URL parsing, host decoding, signals,
  scoring, batch handling. No DOM, no network; unit tested.
- `docs/assets/app.js` — DOM wiring and rendering only.
- `docs/assets/style.css` — hand-written stylesheet.
- `scripts/make_brand.py` — draws the lens mark, favicons and OG card from code.

## Branding

The mark is a lens: concentric rings, cardinal ticks, a glint arc, an amber
iris and a pupil, authored as explicit coordinates in `scripts/make_brand.py`.
The SVG and PNGs come from the same geometry. Palette: ink `#0a0908`, amber
`#d9a441`, parchment `#ece7de`. No stock icons, no icon fonts, no generated
imagery.

## Safety

The site is static and never contacts the analysed URL. External links use
`rel="noopener noreferrer"`, a strict CSP allows only same-origin scripts and
styles, and all user-supplied text is rendered with `textContent`.

## Related

Part of [apt-6](https://github.com/apt-6), local-first tools for people who handle
sensitive data:

| Project | Reach for it when |
| --- | --- |
| [masklog](https://github.com/apt-6/masklog) | you have to share a log but not the secrets in it |
| [linkclean](https://github.com/apt-6/linkclean) | you have to share a link but not the tracking or tokens |
| [tools](https://github.com/apt-6/tools) | you want masklog, linkclean, jsonfmt and passgen in one browser page |
| [atlas](https://github.com/apt-6/atlas) | you need a research resource rather than a utility |

### If PHISHLENS saved you a click

A star is what makes this project findable by the next person who has to triage
a phishing link. It costs one click:
**[
★
 star apt-6/phishlens](https://github.com/apt-6/phishlens)**.

## License

MIT. See [LICENSE](LICENSE).
