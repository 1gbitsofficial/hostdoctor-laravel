<?php

return [

    /*
    |--------------------------------------------------------------------------
    | Timeout & retries
    |--------------------------------------------------------------------------
    |
    | "timeout" is the per-probe timeout in seconds (float). "retries" is the
    | number of extra attempts made when a probe fails with a retryable error
    | (timeouts). Non-retryable failures such as an invalid TLS certificate
    | are never retried.
    |
    */

    'timeout' => 5.0,
    'retries' => 1,

    /*
    |--------------------------------------------------------------------------
    | Safe mode (SSRF protection)
    |--------------------------------------------------------------------------
    |
    | When enabled (the default), HostDoctor refuses to probe targets that
    | are, or resolve to, loopback, link-local, private or otherwise reserved
    | addresses — and re-validates every HTTP redirect hop. Only disable this
    | if the target input is fully trusted (e.g. your own infrastructure
    | tooling), never for user-supplied input.
    |
    */

    'safe_mode' => true,

    /*
    |--------------------------------------------------------------------------
    | HTTP probe
    |--------------------------------------------------------------------------
    */

    'user_agent' => 'HostDoctor/1.0 (Laravel; +https://github.com/1gbitsofficial/hostdoctor-laravel)',

    'http' => [
        'max_redirects' => 10,
        'max_body_bytes' => 65536,
        'expected_status' => null, // e.g. 200 or [200, 204]
    ],

    /*
    |--------------------------------------------------------------------------
    | TLS probe
    |--------------------------------------------------------------------------
    |
    | "ca_file" may point to a CA bundle (PEM). Leave null to use the
    | system / php.ini (openssl.cafile) default.
    |
    */

    'tls' => [
        'expiry_warning_days' => 14,
        'ca_file' => null,
    ],

    /*
    |--------------------------------------------------------------------------
    | Thresholds
    |--------------------------------------------------------------------------
    */

    'thresholds' => [
        'response_time_ms' => 2000,
    ],

    /*
    |--------------------------------------------------------------------------
    | Security headers
    |--------------------------------------------------------------------------
    |
    | Response headers whose presence is reported by the security check.
    | HostDoctor only inspects observable configuration — it is not a
    | vulnerability scanner.
    |
    */

    'security_headers' => [
        'hsts' => 'Strict-Transport-Security',
        'csp' => 'Content-Security-Policy',
        'x_content_type_options' => 'X-Content-Type-Options',
        'x_frame_options' => 'X-Frame-Options',
        'referrer_policy' => 'Referrer-Policy',
        'permissions_policy' => 'Permissions-Policy',
    ],

    /*
    |--------------------------------------------------------------------------
    | Scoring
    |--------------------------------------------------------------------------
    |
    | The health score starts at 100 and each detected issue deducts the
    | points configured below (unknown issue codes deduct 15/5/0 for
    | critical/warning/info severity). Missing security headers use the
    | per-header table and are capped at "security_cap" points in total.
    |
    */

    'scoring' => [
        'deductions' => [
            'DNS_RESOLUTION_FAILED' => 25,
            'CONNECTION_REFUSED' => 25,
            'CONNECTION_TIMEOUT' => 25,
            'HTTP_UNREACHABLE' => 20,
            'HTTP_UNEXPECTED_STATUS' => 15,
            'HTTP_TOO_SLOW' => 10,
            'REDIRECT_LOOP' => 10,
            'TOO_MANY_REDIRECTS' => 5,
            'TARGET_BLOCKED' => 5,
            'TLS_UNAVAILABLE' => 20,
            'TLS_INVALID' => 20,
            'TLS_EXPIRED' => 25,
            'TLS_HOSTNAME_MISMATCH' => 20,
            'TLS_EXPIRING_SOON' => 5,
            'IPV6_UNAVAILABLE' => 2,
        ],
        'security_deductions' => [
            'hsts' => 3,
            'csp' => 3,
            'x_content_type_options' => 2,
            'x_frame_options' => 1,
            'referrer_policy' => 1,
            'permissions_policy' => 1,
        ],
        'security_cap' => 10,
        'status_thresholds' => [
            'healthy' => 90,
            'warning' => 75,
            'degraded' => 50,
        ],
    ],

];
