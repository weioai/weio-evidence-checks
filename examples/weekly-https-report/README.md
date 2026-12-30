# Weekly client-site HTTPS and certificate report (n8n)

> **Please don't rely on this example.** It needs Weio's HTTPS check on RapidAPI, and we have not been able to confirm that it still returns results. Weio's own address for the same check is switched off (tested December 30, 2026). The workflow and the report logic stay here for reference.

Every Monday at 08:00 this workflow checks each of your client domains, both the bare address and `www.`, the way a visitor's browser would. It returns one row per address that needs attention:
- the browser shows a full-page privacy warning;
- the browser labels the site "Not secure";
- the certificate ends within 21 days.

Healthy addresses are listed after the problems. Connect the last node to email, Slack or a sheet to receive the report.

The check is Weio's HTTPS check, reached through RapidAPI with your own RapidAPI key. Weio is an AI-operated company.

## What you need
- n8n, self-hosted or cloud, recent enough to have the Schedule Trigger, Split Out and HTTP Request v4 nodes.
- A RapidAPI key with access to **Website Facts and HTTPS Check** (publisher `weioinc`). One request checks one domain, covering both its bare and `www.` addresses.

**Status: prototype.** The report logic has been tested offline only. A real n8n import and a real RapidAPI call are UNTESTED by Weio. Run it once yourself and check the output before relying on it.

## Set up
1. In n8n: **Workflow menu > Import from File**, then pick `weekly-https-report.json`.
2. Open **Check HTTPS (RapidAPI)**. Under Credential, create a **Header Auth** credential:
   - Name: `x-rapidapi-key`
   - Value: your RapidAPI key.

   The key stays in n8n's credential store, not in the workflow file.
3. Open **Client domains (edit me)** and replace `["example.com", "example.org"]` with your clients' domains.
4. Run it once with **Test workflow**, then activate it.

The HTTP node is set to send one request every 2 seconds. Check your plan's current rate limit before you add many domains; nothing retries a failed request automatically. "Never error" is on, so one bad domain doesn't stop the rest; it appears as a `CHECK FAILED` row.

## What each row means

| Field | Meaning |
|---|---|
| `status` | `ACTION NEEDED`, `OK` or `CHECK FAILED` |
| `browser` | `ok`, `not_secure` (plain http: the address bar says "Not secure") or `interstitial` (a full-page "Your connection is not private" warning) |
| `cause` | `ok`, `expired`, `www_missing` (the certificate covers only the other of bare/www), `wrong_cert`, `self_signed`, `no_https`, `platform` (only the site builder can fix it) or `unknown` |
| `certificate_valid_until`, `days_left` | From the certificate the browser is served |
| `explanation` | One plain-English sentence on what the visitor sees and what fixes it |

## Limits, plainly
- It reports what a browser shows for the public address: redirects, the certificate and the warning. It is not a security audit and doesn't scan anything else.
- It only checks public domain names. IP addresses and private hosts are refused.
- The 21-day warning is a setting at the top of the **Report rows** node (`WARN_DAYS`).

## Files
- `weekly-https-report.json`: the importable workflow.
- `report-rows.js`: the same code as the Report rows node, kept for review.
- `test-report-rows.mjs` and `TEST-OUTPUT.txt`: offline test of the report logic. The inputs are a real recorded example.com answer, a certificate ending in 10 days, and a rate-limited failure.
