<?php

namespace OneGbits\HostDoctor\Report;

/**
 * Machine-readable issue codes. These are part of the public contract:
 * they are stable across releases and (eventually) across HostDoctor SDKs
 * in other languages.
 */
final class IssueCode
{
    public const DNS_RESOLUTION_FAILED = 'DNS_RESOLUTION_FAILED';
    public const CONNECTION_REFUSED = 'CONNECTION_REFUSED';
    public const CONNECTION_TIMEOUT = 'CONNECTION_TIMEOUT';

    public const HTTP_UNREACHABLE = 'HTTP_UNREACHABLE';
    public const HTTP_UNEXPECTED_STATUS = 'HTTP_UNEXPECTED_STATUS';
    public const HTTP_TOO_SLOW = 'HTTP_TOO_SLOW';

    public const REDIRECT_LOOP = 'REDIRECT_LOOP';
    public const TOO_MANY_REDIRECTS = 'TOO_MANY_REDIRECTS';
    public const TARGET_BLOCKED = 'TARGET_BLOCKED';

    public const TLS_UNAVAILABLE = 'TLS_UNAVAILABLE';
    public const TLS_INVALID = 'TLS_INVALID';
    public const TLS_EXPIRED = 'TLS_EXPIRED';
    public const TLS_EXPIRING_SOON = 'TLS_EXPIRING_SOON';
    public const TLS_HOSTNAME_MISMATCH = 'TLS_HOSTNAME_MISMATCH';

    public const IPV6_UNAVAILABLE = 'IPV6_UNAVAILABLE';
    public const SECURITY_HEADER_MISSING = 'SECURITY_HEADER_MISSING';
}
