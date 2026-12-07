# Pishhh
Phishing triage tool for SOC analysts: parses .eml files, extracts indicators and flags phishing signals.
Pishhh automates the first checks an L1 analyst does by hand when a user reports a suspicious email. It reads the raw message, pulls out the headers that matter, and explains **what looks suspicious and why**, so the analyst can reach a verdict faster. The final call is always the analyst's: the tool gives the reasons, not the verdict.
 
> **Status:** early development (v0.1 in progress). Header analysis works; link, attachment and reputation checks are on the roadmap.
 
## Features
 
| Check | What it looks at | Why it matters |
|---|---|---|
| **SPF / DKIM / DMARC** | Results recorded by the receiving mail server in `Authentication-Results` | `dmarc=fail` means the domain shown in `From` did not authenticate the email, the strongest single sign of spoofing |
| **Reply-To vs. From** | Domain of `Reply-To` compared with the domain of `From` | Replies going to a different domain is a classic phishing trick: the email looks like it comes from your bank, but answers go to the attacker |
| **Return-Path vs. From** | Domain of `Return-Path` compared with the domain of `From` | A mismatch can reveal the real sending domain. Treated as a weak signal, because newsletters and bulk mail services do this legitimately |
| **Mail route** | Every `Received` header, split into sending server, receiving server, IP and timestamp | Shows the path the email really took, as opposed to what the `From` claims |
 
Every finding has a severity, a message explaining the problem, and the evidence behind it:
 
| Severity | Meaning |
|---|---|
| `CRITICAL` | Strong sign of phishing or spoofing |
| `WARNING` | Suspicious, worth a closer look |
| `LOW` | Weak signal, only meaningful together with others |
| `INFO` | Check could not run (for example, a header is missing) |
| `UNKNOWN` | Result the tool does not recognise; check the original header |
| `OK` | Check passed |
 
The report starts with a summary count per severity and lists findings from most to least severe.
 
## Example
 
Running Pishhh on a fake phishing email that claims to come from `examplebank.com`:
 
```
$ pishhh samples/fake_phishing.eml
Summary - CRITICAL: 1 WARNING: 2 LOW: 2
Date: Mon, 30 Nov 2026 17:14:20 +0000
From: Example Bank Security <security@examplebank.com>
To: victim@example.org
Subject: Your account has been suspended
Return-path: bounce@cheap-hosting.example
Reply-to: support-desk@freemail.example
--Received Data--
None -> 2002:a05:6a20:9f4e:b0:1a2:3b4c:5d6e
[]
Mon, 30 Nov 2026 09:14:22 -0800 (PST)
vps-4821.cheap-hosting.example -> mx.google.com
['198.51.100.77']
Mon, 30 Nov 2026 09:14:21 -0800 (PST)
mail.examplebank.com -> relay.examplebank.com
['192.0.2.10']
Mon, 30 Nov 2026 09:10:00 -0800
-----------------
[CRITICAL] DMARC: fail The email failed authentication and may be spoofed
  mechanism: dmarc
  result: fail
[WARNING] From doesn't match Reply-To
  from-domain: examplebank.com
  reply-to-domain: freemail.example
[WARNING] SPF: softfail The domain does not fully authorize this sender
  mechanism: spf
  result: softfail
[LOW] From doesn't match Return-Path. Weak signal: common in newsletters and bulk mail services
  from-domain: examplebank.com
  return-path-domain: cheap-hosting.example
[LOW] DKIM: none Weak signal; the domain may lack protection or had an error
  mechanism: dkim
  result: none
```
 
Reading the route from the bottom up: the lowest `Received` header claims the email left the bank's own servers, but the header written by Gmail (`by mx.google.com`) shows it was actually delivered by a rented server at `cheap-hosting.example`. The bottom header was written by the sender and cannot be trusted; the one written by the receiving server can.
 
## Installation

Requires Python 3.8 or newer. Pishhh depends on BeautifulSoup, which pip installs automatically.

Install it directly from GitHub, ideally inside a virtual environment:

```
pip install git+https://github.com/Americo05/Pishhh.git
```

Or clone the repository and install it in editable mode, for development:

```
git clone https://github.com/Americo05/Pishhh.git
cd Pishhh
python -m venv .venv
.venv\Scripts\activate        # Windows
source .venv/bin/activate     # Linux / macOS
pip install -e .
```

## Usage

```
pishhh path/to/email.eml
```

Show the help:

```
pishhh --help
```
 
**Getting a `.eml` file from Gmail:** open the email, click the three dots, choose **Show original**, then **Download original**.
 
Pishhh only reads the file as data. It never opens links, never executes attachments and never sends anything to the internet. Even so, keep real phishing samples inside an isolated VM.
 
## How it works
 
The code is split into blocks with one job each:
 
| File | Role |
|---|---|
| `extractor.py` | **Organises** the email: parses headers, addresses, `Received` hops and authentication results into a dictionary. Draws no conclusions. |
| `analyzer.py` | **Judges** the data: each check returns a list of findings in a common format (`check`, `severity`, `message`, `evidence`). |
| `report.py` | **Presents** the findings: summary, headers, mail route and findings sorted by severity. |
| `main.py` | Reads the command line and connects the other three. |
 
**Which headers are trusted:** an attacker controls every header in the email they send, including fake `Received` and `Authentication-Results` headers. What they cannot control is what the receiving server writes, and receiving servers always add their headers **on top**. Pishhh therefore trusts only the first `Authentication-Results` header (the one added by your own mail provider) and treats lower headers as unverified.
 
## Known limitations
 
- **Subdomains count as different domains.** `examplebank.com` and `bounces.examplebank.com` belong to the same organisation, but the domain comparison flags them as a mismatch.
- **Same free provider, different people.** `alice@gmail.com` in `From` and `mallory@gmail.com` in `Reply-To` pass the domain comparison.
- **Trusted authentication results depend on the file's origin.** Trusting the first `Authentication-Results` header only works if the `.eml` was exported directly from the mailbox that received it. A message forwarded to the SOC, or passed through another system, may have a different header on top.
- **Only the first `Reply-To` address is analysed** when the header contains several.
- **IPv4 only** in the `Received` route; IPv6 hops show no IP.
- **No size limit.** The whole file is loaded into memory, so a very large file can exhaust it.
- **Untrusted text is printed to the terminal.** Header values written by the attacker (such as the subject) are printed as they are, including any terminal control characters.
 
## Roadmap
 
- [ ] Export findings as JSON (`--json`)
- [ ] Short and full report modes
- [ ] Install as a `pishhh` command
- [ ] **Links:** compare the visible link text with the real `href` in the HTML body
- [ ] **Attachments:** hashes, and declared type vs. real file type (hashes only, files are never uploaded)
- [ ] Sender using a free email service with a company display name
- [ ] Trusted delivery hop from the `Received` chain
- [ ] **Reputation enrichment:** VirusTotal, AbuseIPDB and urlscan.io, with API keys in a `.env` file
- [ ] MITRE ATT&CK mapping (T1566 Phishing)
- [ ] Homelab integration: send findings to a SIEM (Wazuh or Elastic)
 
## Similar tools
 
- **[PhishTool](https://www.phishtool.com/)**: commercial phishing analysis platform, used in TryHackMe's SOC Level 1 path.
- **[EML Analyzer](https://github.com/ninoseki/eml_analyzer)**: open-source web app that analyses headers, bodies and attachments, with VirusTotal and urlscan.io integration.
- **[ThePhish](https://github.com/emalderson/ThePhish)**: open-source platform that automates the whole analysis using TheHive, Cortex and MISP.
 
Pishhh is a smaller, command-line tool focused on **explaining** each signal to the analyst, and on fitting into a homelab SOC pipeline.
 
## AI usage

This project was built as a learning exercise with an AI assistant (Claude) as a tutor:
it explained concepts, suggested approaches and reviewed my code. Most of the code
was written by me; some parts (such as the `Received` parsing loop) were written with
the assistant's help and then adapted. The README was drafted with AI assistance
and reviewed by me. All design decisions and security reasoning were discussed and
validated before being included.

## License
 
[MIT](LICENSE)
