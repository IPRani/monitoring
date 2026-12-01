# iprani.com monitoring

A scheduled GitHub Actions workflow that checks the public site and the enquiry
path every ten minutes, and alerts once when something breaks and once when it
recovers. Costs nothing: it runs on a public repository, where Actions minutes
are unlimited.

Run it by hand from the Actions tab ("uptime" -> Run workflow).

## What it checks

| # | Check | Catches |
|---|---|---|
| 1 | `https://iprani.com/` returns 200 | site dark, Vercel/Pages 402, DNS pointed nowhere |
| 2 | `https://iprani.com/contact-us` returns 200 | enquiry page broken by a bad build |
| 3 | `https://iprani.com/thank-you` returns 200 | Google Ads conversion URL dead, so conversions silently read zero |
| 4 | `POST /api/contact` with an empty body returns 400 and the expected message | enquiry function undeployed, unreachable, or erroring |
| 5 | CORS preflight from `https://iprani.com` returns 204 and echoes the origin | Netlify origin allow-list edited, so the browser silently blocks submissions |
| 6 | TLS certificate has more than 14 days left | failed Let's Encrypt renewal, before visitors see a warning |
| 7 | Apex resolves to the four GitHub Pages addresses, and the three Resend records exist | DNS repointed; **Resend records vanishing, the fault that went unnoticed for 14 days** |
| 8 | Resend reports the domain as `verified` | *normally skipped - see below* |

TLS is validated strictly throughout. There is no certificate bypass anywhere in
this repository, because a bad certificate was one of the real incidents this
exists to catch.

## What it does *not* cover

Read this before assuming the monitor has you covered.

- **It does not prove an enquiry email actually arrives.** Nothing here sends a
  real enquiry, on purpose - a synthetic lead every ten minutes would fill the
  firm's inbox with fakes. The final mail-delivery hop is therefore checked only
  by proxy: that the endpoint is alive (4) and that the DNS records mail depends
  on still exist (7). A fault strictly inside Resend's delivery, after a 200
  response, would not be caught here.
- **Check 8 is normally off.** Reading domain status needs a Resend key with
  full access, and we will not store one in a public repository, where it could
  read mail and manage other domains if leaked. The alert key is send-only and
  scoped to `iprani.com`. Check 7 covers the same failure and covers it earlier:
  Resend un-verifies a domain *because* its DNS records went missing, so the DNS
  check is the leading indicator and domain status is the lagging one.
- **Timing is best-effort, not an SLA.** GitHub's scheduler delays scheduled
  runs under load and occasionally skips them. This is a "we find out within the
  hour" monitor. Against faults that previously went unnoticed for four hours
  and for fourteen days, that is still a large win, but it is not instant.
- **If GitHub is down, the monitor is down.** Accepted: the site is on GitHub
  Pages too, so a GitHub outage is visible by other means.
- **It only sees what it checks.** Pages beyond the three above, the content of
  any page, form field validation, page speed, search rankings and analytics are
  all unmonitored. A page that returns 200 with wrong or empty content passes.
- **No out-of-hours escalation.** Alerts are an email and a GitHub issue. Nobody
  is paged; if no one reads email overnight, the gap is until morning.

## Alerting, and why it stays quiet

The open or closed state of a single GitHub issue labelled `uptime-alert` *is*
the monitor's memory. There is no state file.

- First failing run opens the issue and sends one email.
- Subsequent failing runs stay silent, unless *which* checks are failing
  changes, which adds a comment but no email.
- The first fully-passing run comments, closes the issue, and sends one
  recovery email.

A sustained outage therefore produces two emails, not one every ten minutes.
That matters: an alarm that fires every ten minutes gets filtered, and a
filtered alarm is worse than none.

A skipped check is never an alarm.

## Testing the alarm

An untested alarm is not an alarm. Run the workflow manually with an injection
input to break a check on purpose and watch the alert arrive:

- `inject_tls_min_days: 9999` - forces the TLS check to fail.
- `inject_api: https://iprani.netlify.app/api/nope` - forces checks 4 and 5 to fail.
- `inject_apex: example.com` - forces checks 6, 7 and 8 to fail.
- `inject_site: https://expired.badssl.com` - forces checks 1-3 to fail on a
  genuinely bad certificate.

Then re-run with no inputs to confirm the recovery path closes the issue and
sends the recovery email.

## Secrets

| Secret | Purpose | Scope |
|---|---|---|
| `RESEND_ALERT_API_KEY` | sends the alert and recovery emails | **send-only, restricted to `iprani.com`** |
| `RESEND_DOMAIN_READ_API_KEY` | optional; enables check 8 | full access - deliberately not set |
| `GITHUB_TOKEN` | opens and closes the alert issue | provided automatically by Actions |

Repository secrets are not exposed to pull requests from forks, so storing them
in a public repository is safe. Keep the alert key send-only anyway, so a leak
could not read mail or touch another domain.

## Where the site actually lives

Relevant because the checks assume it:

- `iprani.com` is served by **GitHub Pages** from the `IPRani/IPRani` Pages
  build. The apex points at the four Pages addresses; `www` is a CNAME to
  `iprani.github.io`.
- The enquiry endpoint is **cross-origin on Netlify**
  (`iprani.netlify.app/api/contact`), running the real Next.js app. That split
  is why checks 4 and 5 target a different host from checks 1-3.
- Mail is sent through **Resend** from `contact@iprani.com` to
  `ipr@iprani.com`, which depends on the three `send`/`resend._domainkey`
  records in check 7. Zoho handles inbound mail on the root `MX`; nothing here
  touches that.
