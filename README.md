<p align="center"><img src="docs/logo.svg" alt="" width="112"></p>

<h1 align="center">Outpost</h1>

<p align="center"><b>See a website's security the way a stranger does.</b><br>45 outside checks, a report anyone can read, and one small exe for Windows 11.</p>

<p align="center">
<a href="../../releases/latest"><img src="https://img.shields.io/github/v/release/Bosanac515/outpost?label=release&color=1f9d8a&labelColor=0b1f28" alt="Latest release"></a>
<img src="https://img.shields.io/badge/Windows-11-1f9d8a?labelColor=0b1f28" alt="Windows 11">
<img src="https://img.shields.io/badge/checks-45-1f9d8a?labelColor=0b1f28" alt="45 checks">
<img src="https://img.shields.io/badge/tracking-none-1f9d8a?labelColor=0b1f28" alt="No tracking">
<a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-1f9d8a?labelColor=0b1f28" alt="MIT license"></a>
</p>

<p align="center"><a href="#install">Install</a>&nbsp;&nbsp;&nbsp;<a href="#features">Features</a>&nbsp;&nbsp;&nbsp;<a href="#what-it-checks">What it checks</a>&nbsp;&nbsp;&nbsp;<a href="#whats-sent-and-where">Privacy</a>&nbsp;&nbsp;&nbsp;<a href="#faq">FAQ</a>&nbsp;&nbsp;&nbsp;<a href="#disclaimer">Disclaimer</a></p>

<p align="center"><img src="docs/outpost.webp" alt="Outpost checking a site. A watchtower's beam moves around a fort and lights one block for each check, while the problems it finds appear on the right. Then one opens, with the steps to fix it" width="100%"></p>

## Why Outpost

**It only looks.** Outpost never changes a site. It tells you how to fix something, and you make the change. It doesn't sign in, send a form or try out a flaw either. It won't check a site until the owner has approved it, and it reads the DNS record or file that proves it again before every check.

**It says what to do next.** Every finding tells you why it matters, what Outpost saw, where to fix it, and the exact steps. The most urgent ones come first.

**It stays on your PC.** There's no account, no server and no tracking. Results are encrypted for your Windows account, and keys are kept in Windows Credential Manager.

**It draws you a picture.** Each site is a fort with nine walls. Mint blocks hold, amber ones are weak and red ones are gaps, so you can see how a site is doing before you read a word.

## Features

<table>
<tr>
<td width="50%"><a href="docs/home.webp"><img src="docs/home.webp" alt="The home screen, with a row of forts, one for each site"></a><br><b>All your sites in one row.</b> The ones that need you come first.</td>
<td width="50%"><a href="docs/report.webp"><img src="docs/report.webp" alt="Three pages of a PDF report: a summary, a plan, and the steps for each fix"></a><br><b>A report a client can read.</b> A plan, dates to know, and every fix.</td>
</tr>
<tr>
<td><a href="docs/investigate.webp"><img src="docs/investigate.webp" alt="A pasted alert with a hidden command decoded, and what each lookup service says about it"></a><br><b>Investigate anything suspicious.</b> Paste an alert, an email or a log.</td>
<td><a href="docs/repair.webp"><img src="docs/repair.webp" alt="AI suggests how to repair broken-up addresses, each with a tick box, and marks the one it may have guessed"></a><br><b>AI that asks first.</b> You approve each change before anything is looked up.</td>
</tr>
<tr>
<td><a href="docs/read.webp"><img src="docs/read.webp" alt="A message from a fake boss asking for gift cards. On the right, Outpost says it looks like a scam and quotes the four signs that give it away"></a><br><b>Spots scams with no link in them.</b> It shows the words that give them away.</td>
<td><a href="docs/site.webp"><img src="docs/site.webp" alt="A finding opened on a site's page, with why it matters, what Outpost saw and the steps to fix it"></a><br><b>Steps for every fix.</b> Why it matters, what Outpost saw, and what to do.</td>
</tr>
</table>

**Check**
- 45 checks on nine walls, in a minute or two.
- Finds exposed keys of more than 50 kinds, in the pages, the site's scripts and the scripts those load.
- Spots hacked sites: fake "verify you are human" boxes, hidden code and planted spam, in any language.
- Writes a script policy (CSP) for the site from what its pages really use, so turning it on doesn't break the menu, the map or the donation form. Known dangerous addresses are left out, and there's no draft at all while a site looks hacked.
- Names the subdomains it found but didn't check, so you can add each one with a click.

**Report**
- PDF, web page or spreadsheet, with your own name or company on it.
- Every DNS record and header to add is written out in full. In the app, click one to copy it.
- A score for each area, quick wins first, what changed since last time, and whose code runs on the site.

**Watch**
- A weekly check of every approved site, even when Outpost is closed.
- A Windows notification when something gets worse or needs renewing. It leaves out site names, because anyone can see a lock screen.

**Investigate**
- Picks out IP addresses, domains, links, email addresses, file hashes, CVE numbers and crypto addresses, even ones written like `evil[.]com`. Names with look-alike letters, such as a Russian "а" in a fake `paypal.com`, are shown for what they are.
- Decodes the commands that fake verification pages ask people to paste, and says what they'd do.
- Asks up to 12 lookup services, then exports to Markdown, JSON or STIX 2.1.
- Has six harmless examples under **Try an example**, so you can see it work before you paste anything of your own.

**AI, if you want it**
- Uses [Ollama](https://ollama.com) on your own PC, or Groq with your own key. Everything else works with AI turned off.
- Reads any text, even one with nothing to look up. It says what the text wants from you and points out eight signs of a scam, such as rushing you or asking for gift cards.
- Repairs broken-up addresses, like "evil dot com slash login". Outpost flags any change to a letter or a number, and nothing is looked up until you approve it.
- Can't be talked into "this is safe". Outpost checks that every quote is really in the text, then works out the verdict and writes the advice itself.
- Explains lookup results in plain words, under the same rule.
- Drafts the opening of a report. AI text is always labeled, with the name of the model.

## Install

![Prove the site is yours, let Outpost look around, then fix what matters](docs/steps.webp)

1. Download `Outpost.exe` from the [latest release](../../releases/latest) and open it. There's nothing to install.
2. Choose **Add your first site**. If you have the domain's DNS export, paste it into **Subdomains**, because Outpost can't see every name without it.
3. Prove the site is approved with a DNS record, a small file or a signed letter. The first check starts by itself.

Windows may warn that it doesn't know the app, because it isn't signed. To make sure you have the real file, run `Get-FileHash Outpost.exe` in PowerShell and compare it with the SHA-256 on the release page.

## What it checks

![A fort with nine named walls. Mint blocks hold, amber ones are weak, red ones are gaps, lavender ones aren't needed and outlined ones couldn't be checked](docs/walls.webp)

| Wall | Checks |
|---|---|
| **Encryption** | Certificate, TLS versions, HTTPS redirect, redirect path, mixed content |
| **Domain** | Expiry and transfer lock, DNS records, DNSSEC, old subdomains, security contact |
| **Email** | SPF, DKIM, DMARC, MTA-STS, TLS reporting, and whether the address on the site can get mail at all |
| **Browser rules** | Privacy headers, script policy, HSTS, file type safeguard, cookies |
| **Trust** | Access from other sites, clickjacking, open redirects, host header, login tokens |
| **Exposure** | Private files, leaked keys, debug pages, admin pages, source maps |
| **Software** | Outdated software, unsafe defaults, firewall and CDN, HTTP methods, third-party scripts |
| **Hack signs** | Fake "verify you are human" boxes, hidden code, safety list, dangerous neighbors, planted spam |
| **Loose ends** | www address, GPS spots in photos, dead links, privacy page, leftover template text |

**What a site's owner will notice:** at most 150 requests, two a second, that name Outpost in the logs. It won't leave the approved site or connect to private network addresses. The redirect and host header checks use the made-up name `outpost-check.invalid`, which can't exist.

**Limits:**
- Outpost is an outside read, not a penetration test.
- Software flaws are matched by version number. Hosts sometimes patch without changing the number.
- Without a DNS list, subdomains with unusual names can stay hidden.
- A careful attacker can hide from an outside check, so "holding" isn't proof that a site is clean.
- It can't see behind a sign-in, and it doesn't scan ports or WordPress plugins.
- When a firewall blocks a check, Outpost says "couldn't check", never "holding".

## Lookup services

Investigate works without any keys for addresses, domains, links, flaws and Bitcoin. Looking up a file's fingerprint needs a free VirusTotal or abuse.ch key. To hear from more services, add your own in **Settings**, then **Keys and services**. You can test each key there, and turn off any service you don't want.

| Service | Key | Terms to know |
|---|---|---|
| Shodan | Optional | Works without a key for non-commercial use. A paid membership's key adds who runs a server, its names and when it was last seen |
| VirusTotal | Yours, free | Free keys aren't allowed for business work. 4 lookups a minute, 500 a day |
| AbuseIPDB | Yours, free | 1,000 lookups a day |
| URLhaus, ThreatFox, MalwareBazaar | One free abuse.ch key | Free under fair use. Business use may need a paid plan |
| Cloudflare malware filter, domain registries, CISA, EPSS, NVD, mempool.space | None | Free |

Outpost comes with no keys. Each person uses their own, under their own agreement with that service.

## What's sent, and where

| Who | What they get |
|---|---|
| Cloudflare or Google DNS | The names being checked, and the names of sites it links to |
| IANA and domain registries | The domain, for its expiry date |
| Cert Spotter or crt.sh | The domain, for names in public certificate logs |
| endoflife.date and NVD | Names and versions of software, for known flaws |
| GitHub | Nothing about you. Outpost downloads the retire.js list once a week |
| Lookup services | Only what you choose to look up. Mailbox names, private addresses and anything after a link's `?` stay on your PC |
| Groq, for reports | A short list of findings, with no site name, client name, address or key |
| Groq, to read a text | The text you ask it to read. The keys and passwords Outpost recognizes, private addresses, names you chose to leave out and anything it could already read are taken out first |
| Groq, to explain results | What you looked up and what each service said, without mailbox names, private addresses or anything after a link's `?` |

Before anything goes to Groq, **See exactly what goes to Groq's servers** shows it to you, word for word. Look it over, because Outpost can't recognize every secret. With Ollama, it never leaves your PC.

**On your PC:** results and approvals are in `%LOCALAPPDATA%\Outpost`. Keys are in Windows Credential Manager, under names that start with `Outpost/`. Exports go to your Downloads folder and aren't encrypted, so take care where you send them. The weekly check runs from a copy in `%LOCALAPPDATA%\Programs\Outpost`.

## FAQ

**Can I check a site I don't own?**
Only if its owner agrees. Outpost asks for a DNS record, a file on the site or a signed letter first.

**Is this a penetration test?**
No. It reads what any visitor could read and compares it with good practice. A tester does far more, by hand.

**Do I need AI or any keys?**
No. All 45 checks, the reports and most lookups work without them.

**Can the AI make things up?**
Yes, so Outpost doesn't trust it. When it reads a text, every quote and every repair must match something you pasted, and you approve the repairs. When it explains or summarizes, the text is labeled as AI and the facts are right below it.

**Everything is too small or too big.**
Outpost sizes itself to your screen. **Zoom** is at the top right, and Ctrl with + or - does the same. It remembers your choice.

**Does it run on Mac or Linux?**
No. It relies on parts of Windows for its window, encryption, saved keys and weekly check.

**How do I remove it?**
Turn off the weekly check, remove your keys in Settings, then delete the two folders named above and the app.

## Build it yourself

Install [Go](https://go.dev/dl), then run:

```
source\build.cmd
```

It runs the tests, then makes `Outpost.exe`. Go downloads two libraries and refuses them unless they match the checksums in `go.sum`.

| Path | What's there |
|---|---|
| `source/scan` | The 45 checks, the lookups, and the rules for what AI may see |
| `source/ui` | The screens, in plain JavaScript and CSS |
| `source/*.go` | The window, saved data, reports, AI and the weekly check |

Found a security problem in Outpost? Please report it privately, as [SECURITY.md](SECURITY.md) explains.

## Disclaimer

- **Only check sites you own or have clear permission to check.** Checking someone else's site without it may be against the law where you live. You're responsible for how you use Outpost.
- Outpost comes with **no warranty**. Nobody promises that a site is safe because Outpost found nothing, and the authors aren't liable for what happens when you use it. The [license](LICENSE) has the full wording.
- Follow the terms of each lookup service. What you do with your keys is between you and them.
- Outpost is an independent project by one person. It isn't connected with, or approved by, Binalyze, Shodan, VirusTotal, AbuseIPDB, abuse.ch, Cloudflare, Groq, Ollama or any other company or product named here, including others called Outpost. Their names belong to them.
- The sites, lookup answers and report summary in the pictures are made up. The AI text in the Investigate pictures is what Groq really answered.

## Credits

- [retire.js](https://github.com/RetireJS/retire.js), for its list of libraries with known flaws.
- [Betterleaks](https://github.com/betterleaks/betterleaks), for the shapes of many keys.
- [OopsKey](https://github.com/LMGsec/OopsKey), for the idea of following scripts to find keys.

Everything Outpost includes from other people is listed in [LICENSES.txt](source/LICENSES.txt).

Free under the [MIT license](LICENSE).
