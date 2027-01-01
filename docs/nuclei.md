# Nuclei DAST Commands

Run these from the target working directory so `gf-*.txt` and `https-subs.txt` resolve.

## CRLF Injection

```bash
nuclei -l gf-crlf.txt -t ~/nuclei-templates/dast/vulnerabilities/crlf/ -dast -c 50 -rl 100 -retries 2 -o nuclei-dast-crlf.txt
```

## Client-Side Template Injection (CSTI)

```bash
nuclei -l gf-injection.txt -t ~/nuclei-templates/dast/vulnerabilities/csti/ -dast -headless -c 50 -rl 100 -retries 2 -o nuclei-dast-csti.txt
```

## General Injection

```bash
nuclei -l gf-injection.txt -t ~/nuclei-templates/dast/vulnerabilities/injection/ -dast -c 50 -rl 100 -retries 2 -o nuclei-dast-injection.txt
```

## Local File Inclusion (LFI)

```bash
nuclei -l gf-lfi.txt -t ~/nuclei-templates/dast/vulnerabilities/lfi/ -dast -c 50 -rl 100 -retries 2 -o nuclei-dast-lfi.txt
```

## Open Redirect

```bash
nuclei -l gf-redirect.txt -t ~/nuclei-templates/dast/vulnerabilities/redirect/ -dast -c 50 -rl 100 -retries 2 -o nuclei-dast-redirect.txt
```

## Remote File Inclusion (RFI)

```bash
nuclei -l gf-rfi.txt -t ~/nuclei-templates/dast/vulnerabilities/rfi/ -dast -c 50 -rl 100 -retries 2 -o nuclei-dast-rfi.txt
```

## SQL Injection (SQLi)

```bash
nuclei -l gf-sqli.txt -t ~/nuclei-templates/dast/vulnerabilities/sqli/ -dast -c 50 -rl 100 -retries 2 -o nuclei-dast-sqli.txt
```

## Server-Side Request Forgery (SSRF)

```bash
nuclei -l gf-ssrf.txt -t ~/nuclei-templates/dast/vulnerabilities/ssrf/ -dast -c 50 -rl 100 -retries 2 -o nuclei-dast-ssrf.txt
```

## Server-Side Template Injection (SSTI)

```bash
nuclei -l gf-ssti.txt -t ~/nuclei-templates/dast/vulnerabilities/ssti/ -dast -c 50 -rl 100 -retries 2 -o nuclei-dast-ssti.txt
```

## Cross-Site Scripting (XSS)

```bash
nuclei -l gf-injection.txt -t ~/nuclei-templates/dast/vulnerabilities/xss/ -dast -c 50 -rl 100 -retries 2 -o nuclei-dast-xss.txt
```

## XML External Entity (XXE)

```bash
nuclei -l gf-injection.txt -t ~/nuclei-templates/dast/vulnerabilities/xxe/ -dast -c 50 -rl 100 -retries 2 -o nuclei-dast-xxe.txt
```

## Command Injection (CMDI)

```bash
nuclei -l https-subs.txt -t ~/nuclei-templates/dast/vulnerabilities/cmdi/ -dast -c 50 -rl 100 -retries 2 -o nuclei-dast-cmdi.txt
```

## CVE Scan

```bash
nuclei -l https-subs.txt -t ~/nuclei-templates/dast/cves/ -dast -c 50 -rl 100 -retries 2 -o nuclei-dast-cves.txt
```

## AI Security Scan

```bash
nuclei -l https-subs.txt -t ~/nuclei-templates/dast/ai/ -dast -c 50 -rl 100 -retries 2 -o nuclei-dast-ai.txt
```

## API Security Scan

Scan discovered API endpoints with Nuclei DAST templates:

```bash
# Pipe live API endpoints through httpx, then Nuclei DAST vulnerability templates
cat api-endpoints.txt | httpx -silent -mc 200,201,401,403 | nuclei -t dast/vulnerabilities/ -H "Content-Type: application/json" -rl 20 -c 5 -o api-nuclei-results.txt

# Specific API exposure templates against the endpoint list
nuclei -l api-endpoints.txt -t http/exposures/apis/ -o api-specific-scans.txt
```

Run `api-endpoints.txt` from your recon output (e.g. `recon/<domain>/api-endpoints.txt`). These are **Step 16 manual** commands — they are **not** run by `./api/api-testing.sh`.
