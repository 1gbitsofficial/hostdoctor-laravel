# Changelog

All notable changes to `1gbits/hostdoctor-laravel` are documented in this file.

## 1.0.0 - 2026-08-11

Initial release.

- Full check pipeline (`HostDoctor::check()`) producing a normalized report (schema `1.0`) with health score, status and machine-readable issues
- HTTP doctor: status code, response time, HTTP protocol, timing breakdown, manual redirect following with loop detection
- Redirect doctor: chain, count, loop flag
- TLS doctor: certificate validity, hostname match, expiration (`days_remaining`), protocol, issuer/subject/SAN
- TCP doctor: single- and multi-port connectivity with latency
- Network doctor: IPv4/IPv6 resolution and dual-stack availability
- Security-headers doctor: HSTS, CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy
- Configurable scoring (deductions, per-header security deductions with cap, status thresholds)
- Stable issue codes with `info`/`warning`/`critical` severities
- Safe mode (default on): blocks loopback/link-local/private/reserved targets, re-validates every redirect hop, pins connections to validated IPs
- Response body size cap and secret redaction (`Authorization` etc.) in reports
- Timeout with retry-on-timeout only
- Artisan commands: `hostdoctor:check`, `hostdoctor:tls`, `hostdoctor:port` with CI exit codes (0/1/2/3) and `--json`
- Laravel 8–12, PHP 8.0+
