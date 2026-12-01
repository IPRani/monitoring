# monitoring

Uptime and enquiry-path monitoring for [iprani.com](https://iprani.com).

A scheduled GitHub Actions workflow checks the public site, the cross-origin
enquiry endpoint, the TLS certificate and the DNS records that mail depends on,
then alerts once on failure and once on recovery.

**Read [`monitoring/README.md`](monitoring/README.md)** for what it checks, what
it deliberately does not cover, and how to test the alarm.

This repository is public so that Actions minutes are free. It contains no
credentials; the alert key is a send-only Resend key held as a repository
secret, which GitHub never exposes to forks.
