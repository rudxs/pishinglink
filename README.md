# PhishGuard – Phishing URL Detection System

A rule-based web application that checks a website URL for phishing warning signs
and classifies it as **Potentially Safe** or **Suspicious**, with a 0–100 risk score
and an explanation for every decision.

Needs only Python 3.8+ (standard library — nothing to install).

**Author:** Rudra Pushkar Saini  
**Presentation:** [Phishing_URL_Detection_System.pptx](Phishing_URL_Detection_System.pptx)

![Suspicious URL result](screenshots/03_phishing.png)

## Run

```bash
git clone <this-repo-url>
cd <repo-folder>
python3 app.py
```

```bash
python3 app.py            # open http://127.0.0.1:8000
python3 app.py 9000       # use another port
```

Command line:

```bash
python3 detector.py "http://paypal-secure-login.tk/verify/account"
python3 detector.py "https://www.google.com" --json
```

Evaluation and tests:

```bash
python3 evaluate.py
python3 -m unittest discover tests
```

## How it works

1. **Validate** the input (no spaces, http/https only, must have a domain); add `http://` if missing.
2. **Parse** the URL into protocol, hostname, registered domain, TLD, subdomains, port, path, query.
3. **Run 17 checks** in four categories:

| Category  | Checks (risk points) |
|-----------|----------------------|
| Protocol  | no HTTPS (+15), non-standard port (+10) |
| Domain    | IP host (+25), brand impersonation (+25), risky TLD (+15), URL shortener (+15), punycode (+15), domain > 30 chars (+10), hyphens (+5/+10), ≥ 3 subdomains (+10), digits in name (+5) |
| Structure | '@' symbol (+20), URL 54–75 / > 75 chars (+5/+10), '//' redirect (+10), 'http' inside domain (+10), heavy %-encoding (+5) |
| Content   | suspicious keywords (+5 each, max 20) |

4. **Score** = sum of points, capped at 100.
5. **Classify**: 0–29 Potentially Safe · 30–59 Suspicious · 60–100 Suspicious (high risk).

## API

| Method | Path | Body / query | Returns |
|--------|------|--------------|---------|
| GET  | `/api/analyze?url=…` | – | full report |
| POST | `/api/analyze` | `{"url": "…"}` | full report |
| POST | `/api/batch`   | `{"urls": ["…", …]}` (max 100) | summary per URL |
| GET  | `/api/samples` | – | labelled sample URLs |

## Results

On the 50-URL sample set in `data/sample_urls.csv` (25 genuine sites, 25 synthetic
phishing-style URLs written for this project): accuracy 98%, precision 100%, recall 96%.
The one miss is phishing hosted on a trusted platform (`sites.google.com/...`).
The sample set is small and was built alongside the rules, so treat these numbers as a
check that the rules work as designed, not as real-world accuracy.

## Limitations

- Looks at the URL text only (not page content, certificates or domain age).
- Brand, TLD and shortener lists are fixed in `detector.py`.
- A "Potentially Safe" result is not a guarantee.

## Screenshots

| Safe URL | Batch scan |
|----------|------------|
| ![Safe result](screenshots/02_safe.png) | ![Batch scan](screenshots/05_batch_mixed.png) |

| Command line | Evaluation and tests |
|--------------|----------------------|
| ![CLI](screenshots/07_cli.png) | ![Evaluation](screenshots/08_eval.png) |

## Project structure

```
detector.py          detection engine (rules, scoring, CLI)
Phishing_URL_Detection_System.pptx   project presentation
app.py               web server + JSON API
evaluate.py          accuracy report on the sample set
static/              web interface (index.html, style.css, app.js)
data/sample_urls.csv labelled sample URLs
tests/               unit tests
screenshots/         screenshots of the running app
```
