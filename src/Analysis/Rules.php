<?php

namespace OneGbits\HostDoctor\Analysis;

use OneGbits\HostDoctor\Report\Issue;
use OneGbits\HostDoctor\Report\IssueCode;
use OneGbits\HostDoctor\Report\Severity;
use OneGbits\HostDoctor\Support\Target;

/**
 * The rule engine: turns normalized check data into issues.
 * Pure — no I/O — so behaviour is fully unit-testable.
 */
class Rules
{
    /**
     * @param  array<string, array>  $checks
     * @return Issue[]
     */
    public function evaluate(Target $target, array $checks, array $config): array
    {
        $issues = [];

        $this->networkRules($target, $checks, $issues);
        $this->portRules($target, $checks, $issues);
        $this->tlsRules($checks, $config, $issues);
        $this->httpRules($checks, $config, $issues);
        $this->securityRules($checks, $issues);

        return $issues;
    }

    /**
     * @param  Issue[]  $issues
     */
    private function networkRules(Target $target, array $checks, array &$issues): void
    {
        $network = $checks['network'] ?? null;

        if ($network === null) {
            return;
        }

        if (! ($network['reachable'] ?? false) && ! $target->hostIsIp) {
            $issues[] = new Issue(
                IssueCode::DNS_RESOLUTION_FAILED,
                Severity::CRITICAL,
                "DNS resolution failed for host '{$target->host}'",
                'network'
            );

            return;
        }

        if (! ($network['ipv6_available'] ?? false) && ! $target->hostIsIp) {
            $issues[] = new Issue(
                IssueCode::IPV6_UNAVAILABLE,
                Severity::INFO,
                'Host has no AAAA (IPv6) records',
                'network'
            );
        }
    }

    /**
     * @param  Issue[]  $issues
     */
    private function portRules(Target $target, array $checks, array &$issues): void
    {
        $ports = $checks['ports'] ?? null;

        if ($ports === null || $ports === []) {
            return;
        }

        $primary = $target->effectivePort();

        if ($primary !== null) {
            $entry = $ports[(string) $primary] ?? null;

            if ($entry !== null && ($entry['status'] ?? '') !== 'open') {
                $issues[] = $this->connectionIssue((string) $primary, $entry['status'] ?? 'closed');
            }

            return;
        }

        // No explicit/derived port (bare host or IP): only complain when
        // nothing at all accepted a connection.
        $anyOpen = false;
        $anyTimeout = false;

        foreach ($ports as $entry) {
            if (($entry['status'] ?? '') === 'open') {
                $anyOpen = true;
            }

            if (($entry['status'] ?? '') === 'timeout') {
                $anyTimeout = true;
            }
        }

        if (! $anyOpen) {
            $list = implode(', ', array_keys($ports));
            $issues[] = $this->connectionIssue($list, $anyTimeout ? 'timeout' : 'closed');
        }
    }

    private function connectionIssue(string $ports, string $status): Issue
    {
        if ($status === 'timeout') {
            return new Issue(
                IssueCode::CONNECTION_TIMEOUT,
                Severity::CRITICAL,
                "TCP connection to port {$ports} timed out",
                'ports'
            );
        }

        return new Issue(
            IssueCode::CONNECTION_REFUSED,
            Severity::CRITICAL,
            "TCP connection to port {$ports} was refused",
            'ports'
        );
    }

    /**
     * @param  Issue[]  $issues
     */
    private function tlsRules(array $checks, array $config, array &$issues): void
    {
        $tls = $checks['tls'] ?? null;

        if ($tls === null) {
            return;
        }

        if (! ($tls['enabled'] ?? false)) {
            $issues[] = new Issue(
                IssueCode::TLS_UNAVAILABLE,
                Severity::CRITICAL,
                'TLS handshake failed: ' . ($tls['error'] ?? 'endpoint unreachable'),
                'tls'
            );

            return;
        }

        $days = $tls['certificate']['days_remaining'] ?? null;

        if (! ($tls['valid'] ?? false)) {
            switch ($tls['failure'] ?? null) {
                case 'expired':
                    $ago = $days !== null ? abs($days) : null;
                    $issues[] = new Issue(
                        IssueCode::TLS_EXPIRED,
                        Severity::CRITICAL,
                        $ago !== null
                            ? "TLS certificate expired {$ago} day(s) ago"
                            : 'TLS certificate has expired',
                        'tls',
                        $days !== null ? ['days_remaining' => $days] : []
                    );
                    break;

                case 'hostname_mismatch':
                    $issues[] = new Issue(
                        IssueCode::TLS_HOSTNAME_MISMATCH,
                        Severity::CRITICAL,
                        'TLS certificate does not match the requested hostname',
                        'tls'
                    );
                    break;

                default:
                    $issues[] = new Issue(
                        IssueCode::TLS_INVALID,
                        Severity::CRITICAL,
                        'TLS certificate could not be verified'
                            . (! empty($tls['error']) ? ' (' . $tls['error'] . ')' : ''),
                        'tls'
                    );
            }

            return;
        }

        $warnDays = (int) ($config['tls']['expiry_warning_days'] ?? 14);

        if ($days !== null && $days >= 0 && $days < $warnDays) {
            $issues[] = new Issue(
                IssueCode::TLS_EXPIRING_SOON,
                Severity::WARNING,
                "TLS certificate expires in {$days} day(s)",
                'tls',
                ['days_remaining' => $days]
            );
        }
    }

    /**
     * @param  Issue[]  $issues
     */
    private function httpRules(array $checks, array $config, array &$issues): void
    {
        $http = $checks['http'] ?? null;

        if ($http === null) {
            return;
        }

        if ($http['redirect_loop'] ?? false) {
            $issues[] = new Issue(
                IssueCode::REDIRECT_LOOP,
                Severity::CRITICAL,
                'Redirect loop detected after ' . ($http['redirects'] ?? 0) . ' redirect(s)',
                'http'
            );
        }

        if ($http['redirects_exceeded'] ?? false) {
            $issues[] = new Issue(
                IssueCode::TOO_MANY_REDIRECTS,
                Severity::WARNING,
                'Stopped after ' . ($http['redirects'] ?? 0) . ' redirects without a final response',
                'http'
            );
        }

        if (! empty($http['blocked_redirect'])) {
            $issues[] = new Issue(
                IssueCode::TARGET_BLOCKED,
                Severity::WARNING,
                "Redirect to '{$http['blocked_redirect']}' was blocked by safe mode",
                'http',
                ['url' => $http['blocked_redirect']]
            );
        }

        if (! ($http['reachable'] ?? false)) {
            if (! ($http['redirect_loop'] ?? false)
                && ! ($http['redirects_exceeded'] ?? false)
                && empty($http['blocked_redirect'])
            ) {
                $code = IssueCode::HTTP_UNREACHABLE;

                if (($http['error_code'] ?? null) === 'timeout') {
                    $code = IssueCode::CONNECTION_TIMEOUT;
                }

                $issues[] = new Issue(
                    $code,
                    Severity::CRITICAL,
                    'HTTP request failed: ' . ($http['error'] ?? 'no response'),
                    'http'
                );
            }

            return;
        }

        $status = (int) $http['status_code'];
        $expected = $config['http']['expected_status'] ?? null;

        if ($expected !== null) {
            $expectedList = array_map('intval', (array) $expected);

            if (! in_array($status, $expectedList, true)) {
                $issues[] = new Issue(
                    IssueCode::HTTP_UNEXPECTED_STATUS,
                    Severity::CRITICAL,
                    "HTTP responded with status {$status}, expected " . implode(' or ', $expectedList),
                    'http',
                    ['status_code' => $status, 'expected' => $expectedList]
                );
            }
        } elseif ($status >= 400) {
            $issues[] = new Issue(
                IssueCode::HTTP_UNEXPECTED_STATUS,
                $status >= 500 ? Severity::CRITICAL : Severity::WARNING,
                "HTTP responded with error status {$status}",
                'http',
                ['status_code' => $status]
            );
        }

        $threshold = (int) ($config['thresholds']['response_time_ms'] ?? 2000);
        $responseTime = $http['response_time_ms'] ?? null;

        if ($responseTime !== null && $responseTime > $threshold) {
            $issues[] = new Issue(
                IssueCode::HTTP_TOO_SLOW,
                Severity::WARNING,
                "Response time {$responseTime} ms exceeds the {$threshold} ms threshold",
                'http',
                ['response_time_ms' => $responseTime, 'threshold_ms' => $threshold]
            );
        }
    }

    /**
     * @param  Issue[]  $issues
     */
    private function securityRules(array $checks, array &$issues): void
    {
        $security = $checks['security'] ?? null;

        if ($security === null) {
            return;
        }

        foreach ($security['headers'] ?? [] as $key => $entry) {
            if ($entry['present'] ?? false) {
                continue;
            }

            if (($entry['applicable'] ?? true) === false) {
                continue;
            }

            $issues[] = new Issue(
                IssueCode::SECURITY_HEADER_MISSING,
                in_array($key, ['hsts', 'csp'], true) ? Severity::WARNING : Severity::INFO,
                "{$entry['header']} header is missing",
                'security',
                ['key' => $key, 'header' => $entry['header']]
            );
        }
    }
}
