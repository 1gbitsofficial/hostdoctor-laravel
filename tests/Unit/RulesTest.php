<?php

namespace OneGbits\HostDoctor\Tests\Unit;

use OneGbits\HostDoctor\Analysis\Rules;
use OneGbits\HostDoctor\HostDoctor;
use OneGbits\HostDoctor\Report\Issue;
use OneGbits\HostDoctor\Report\IssueCode;
use OneGbits\HostDoctor\Report\Severity;
use OneGbits\HostDoctor\Support\Target;
use PHPUnit\Framework\TestCase;

class RulesTest extends TestCase
{
    private Rules $rules;
    private array $config;

    protected function setUp(): void
    {
        $this->rules = new Rules();
        $this->config = HostDoctor::defaultConfig();
    }

    /**
     * @return string[]
     */
    private function codes(array $issues): array
    {
        return array_map(fn (Issue $i) => $i->code, $issues);
    }

    public function test_dns_failure_is_critical(): void
    {
        $issues = $this->rules->evaluate(Target::parse('https://example.com'), [
            'network' => ['reachable' => false, 'ipv4' => [], 'ipv6' => [], 'ipv4_available' => false, 'ipv6_available' => false],
        ], $this->config);

        $this->assertSame([IssueCode::DNS_RESOLUTION_FAILED], $this->codes($issues));
        $this->assertSame(Severity::CRITICAL, $issues[0]->severity);
    }

    public function test_missing_ipv6_is_info(): void
    {
        $issues = $this->rules->evaluate(Target::parse('https://example.com'), [
            'network' => ['reachable' => true, 'ipv4' => ['203.0.113.10'], 'ipv6' => [], 'ipv4_available' => true, 'ipv6_available' => false],
        ], $this->config);

        $this->assertSame([IssueCode::IPV6_UNAVAILABLE], $this->codes($issues));
        $this->assertSame(Severity::INFO, $issues[0]->severity);
    }

    public function test_no_ipv6_issue_for_ip_targets(): void
    {
        $issues = $this->rules->evaluate(Target::parse('203.0.113.10'), [
            'network' => ['reachable' => true, 'ipv4' => ['203.0.113.10'], 'ipv6' => [], 'ipv4_available' => true, 'ipv6_available' => false],
        ], $this->config);

        $this->assertSame([], $this->codes($issues));
    }

    public function test_primary_port_closed_is_connection_refused(): void
    {
        $issues = $this->rules->evaluate(Target::parse('https://example.com'), [
            'ports' => [
                '80' => ['port' => 80, 'status' => 'open', 'latency_ms' => 10, 'error' => null],
                '443' => ['port' => 443, 'status' => 'closed', 'latency_ms' => null, 'error' => 'refused'],
            ],
        ], $this->config);

        $this->assertSame([IssueCode::CONNECTION_REFUSED], $this->codes($issues));
    }

    public function test_secondary_port_closed_is_not_an_issue(): void
    {
        $issues = $this->rules->evaluate(Target::parse('https://example.com'), [
            'ports' => [
                '80' => ['port' => 80, 'status' => 'closed', 'latency_ms' => null, 'error' => 'refused'],
                '443' => ['port' => 443, 'status' => 'open', 'latency_ms' => 10, 'error' => null],
            ],
        ], $this->config);

        $this->assertSame([], $this->codes($issues));
    }

    public function test_bare_host_with_all_ports_down_reports_timeout_when_any_timed_out(): void
    {
        $issues = $this->rules->evaluate(Target::parse('example.com'), [
            'ports' => [
                '80' => ['port' => 80, 'status' => 'closed', 'latency_ms' => null, 'error' => 'refused'],
                '443' => ['port' => 443, 'status' => 'timeout', 'latency_ms' => null, 'error' => 'timed out'],
            ],
        ], $this->config);

        $this->assertSame([IssueCode::CONNECTION_TIMEOUT], $this->codes($issues));
    }

    public function test_bare_host_with_one_open_port_has_no_port_issue(): void
    {
        $issues = $this->rules->evaluate(Target::parse('example.com'), [
            'ports' => [
                '80' => ['port' => 80, 'status' => 'closed', 'latency_ms' => null, 'error' => 'refused'],
                '443' => ['port' => 443, 'status' => 'open', 'latency_ms' => 9, 'error' => null],
            ],
        ], $this->config);

        $this->assertSame([], $this->codes($issues));
    }

    public function test_tls_failures_map_to_specific_codes(): void
    {
        $target = Target::parse('https://example.com');

        $cases = [
            ['expired', -3, IssueCode::TLS_EXPIRED],
            ['hostname_mismatch', 100, IssueCode::TLS_HOSTNAME_MISMATCH],
            ['untrusted', 100, IssueCode::TLS_INVALID],
        ];

        foreach ($cases as [$failure, $days, $expected]) {
            $issues = $this->rules->evaluate($target, [
                'tls' => [
                    'enabled' => true,
                    'valid' => false,
                    'hostname_match' => $failure !== 'hostname_mismatch',
                    'protocol' => 'TLSv1.2',
                    'certificate' => ['days_remaining' => $days],
                    'failure' => $failure,
                    'error' => 'verify failed',
                ],
            ], $this->config);

            $this->assertSame([$expected], $this->codes($issues), "failure={$failure}");
        }
    }

    public function test_tls_unreachable_is_tls_unavailable(): void
    {
        $issues = $this->rules->evaluate(Target::parse('https://example.com'), [
            'tls' => ['enabled' => false, 'valid' => false, 'hostname_match' => null, 'protocol' => null, 'certificate' => null, 'failure' => 'unreachable', 'error' => 'refused'],
        ], $this->config);

        $this->assertSame([IssueCode::TLS_UNAVAILABLE], $this->codes($issues));
    }

    public function test_tls_expiring_soon_is_warning(): void
    {
        $issues = $this->rules->evaluate(Target::parse('https://example.com'), [
            'tls' => [
                'enabled' => true,
                'valid' => true,
                'hostname_match' => true,
                'protocol' => 'TLSv1.3',
                'certificate' => ['days_remaining' => 8],
                'failure' => null,
                'error' => null,
            ],
        ], $this->config);

        $this->assertSame([IssueCode::TLS_EXPIRING_SOON], $this->codes($issues));
        $this->assertSame(Severity::WARNING, $issues[0]->severity);
        $this->assertSame(8, $issues[0]->context['days_remaining']);
    }

    public function test_healthy_tls_produces_no_issue(): void
    {
        $issues = $this->rules->evaluate(Target::parse('https://example.com'), [
            'tls' => [
                'enabled' => true,
                'valid' => true,
                'hostname_match' => true,
                'protocol' => 'TLSv1.3',
                'certificate' => ['days_remaining' => 60],
                'failure' => null,
                'error' => null,
            ],
        ], $this->config);

        $this->assertSame([], $this->codes($issues));
    }

    public function test_http_timeout_maps_to_connection_timeout(): void
    {
        $issues = $this->rules->evaluate(Target::parse('https://example.com'), [
            'http' => $this->http(['reachable' => false, 'status_code' => null, 'error' => 'timed out', 'error_code' => 'timeout']),
        ], $this->config);

        $this->assertSame([IssueCode::CONNECTION_TIMEOUT], $this->codes($issues));
    }

    public function test_http_failure_maps_to_http_unreachable(): void
    {
        $issues = $this->rules->evaluate(Target::parse('https://example.com'), [
            'http' => $this->http(['reachable' => false, 'status_code' => null, 'error' => 'connection refused', 'error_code' => 'refused']),
        ], $this->config);

        $this->assertSame([IssueCode::HTTP_UNREACHABLE], $this->codes($issues));
    }

    public function test_http_5xx_is_critical_unexpected_status(): void
    {
        $issues = $this->rules->evaluate(Target::parse('https://example.com'), [
            'http' => $this->http(['status_code' => 503]),
        ], $this->config);

        $this->assertSame([IssueCode::HTTP_UNEXPECTED_STATUS], $this->codes($issues));
        $this->assertSame(Severity::CRITICAL, $issues[0]->severity);
    }

    public function test_http_4xx_is_warning_unexpected_status(): void
    {
        $issues = $this->rules->evaluate(Target::parse('https://example.com'), [
            'http' => $this->http(['status_code' => 404]),
        ], $this->config);

        $this->assertSame([IssueCode::HTTP_UNEXPECTED_STATUS], $this->codes($issues));
        $this->assertSame(Severity::WARNING, $issues[0]->severity);
    }

    public function test_expected_status_mismatch_is_critical(): void
    {
        $config = $this->config;
        $config['http']['expected_status'] = [200, 204];

        $issues = $this->rules->evaluate(Target::parse('https://example.com'), [
            'http' => $this->http(['status_code' => 301]),
        ], $config);

        $this->assertSame([IssueCode::HTTP_UNEXPECTED_STATUS], $this->codes($issues));
        $this->assertSame([200, 204], $issues[0]->context['expected']);
    }

    public function test_expected_status_match_produces_no_issue(): void
    {
        $config = $this->config;
        $config['http']['expected_status'] = 200;

        $issues = $this->rules->evaluate(Target::parse('https://example.com'), [
            'http' => $this->http(['status_code' => 200]),
        ], $config);

        $this->assertSame([], $this->codes($issues));
    }

    public function test_slow_response_is_warning(): void
    {
        $issues = $this->rules->evaluate(Target::parse('https://example.com'), [
            'http' => $this->http(['response_time_ms' => 2500]),
        ], $this->config);

        $this->assertSame([IssueCode::HTTP_TOO_SLOW], $this->codes($issues));
    }

    public function test_redirect_loop_and_blocked_redirect(): void
    {
        $issues = $this->rules->evaluate(Target::parse('https://example.com'), [
            'http' => $this->http([
                'reachable' => false,
                'status_code' => null,
                'redirect_loop' => true,
                'redirects' => 3,
            ]),
        ], $this->config);

        $this->assertSame([IssueCode::REDIRECT_LOOP], $this->codes($issues));

        $issues = $this->rules->evaluate(Target::parse('https://example.com'), [
            'http' => $this->http([
                'reachable' => false,
                'status_code' => null,
                'blocked_redirect' => 'http://169.254.169.254/',
            ]),
        ], $this->config);

        $this->assertSame([IssueCode::TARGET_BLOCKED], $this->codes($issues));
    }

    public function test_missing_security_headers_generate_issues_with_context(): void
    {
        $issues = $this->rules->evaluate(Target::parse('https://example.com'), [
            'security' => [
                'https' => true,
                'headers' => [
                    'hsts' => ['header' => 'Strict-Transport-Security', 'present' => true, 'value' => 'max-age=1'],
                    'csp' => ['header' => 'Content-Security-Policy', 'present' => false, 'value' => null],
                    'x_content_type_options' => ['header' => 'X-Content-Type-Options', 'present' => false, 'value' => null],
                ],
            ],
        ], $this->config);

        $this->assertSame(
            [IssueCode::SECURITY_HEADER_MISSING, IssueCode::SECURITY_HEADER_MISSING],
            $this->codes($issues)
        );
        $this->assertSame('csp', $issues[0]->context['key']);
        $this->assertSame(Severity::WARNING, $issues[0]->severity);
        $this->assertSame(Severity::INFO, $issues[1]->severity);
    }

    public function test_inapplicable_hsts_is_skipped(): void
    {
        $issues = $this->rules->evaluate(Target::parse('http://example.com'), [
            'security' => [
                'https' => false,
                'headers' => [
                    'hsts' => ['header' => 'Strict-Transport-Security', 'present' => false, 'value' => null, 'applicable' => false],
                ],
            ],
        ], $this->config);

        $this->assertSame([], $this->codes($issues));
    }

    private function http(array $overrides): array
    {
        return $overrides + [
            'reachable' => true,
            'status_code' => 200,
            'response_time_ms' => 150,
            'protocol' => 'HTTP/2',
            'final_url' => 'https://example.com/',
            'redirects' => 0,
            'redirect_chain' => [],
            'redirect_loop' => false,
            'redirects_exceeded' => false,
            'blocked_redirect' => null,
            'headers' => [],
            'timing' => null,
            'truncated' => false,
            'error' => null,
            'error_code' => null,
        ];
    }
}
