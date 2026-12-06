# VulnInsight

Web vulnerability scanner supporting all sub-types out-of-the-box:
- **XSS**: Reflected XSS, Stored XSS, and browser-backed DOM XSS (Playwright + Chromium).
- **SQLi**: Error-based SQLi, Boolean-based blind SQLi, and Time-based blind SQLi.

## Build & Run

```bash
git clone <YOUR_REPO_URL>
cd VulnInsight
chmod +x build.sh
./build.sh
vulninsight -u "https://YOUR-LAB.web-security-academy.net/" -o reports/lab.pdf
```
*(You can also run `make` or `./install.sh`.)*
