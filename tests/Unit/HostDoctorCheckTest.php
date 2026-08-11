<?php

namespace OneGbits\HostDoctor\Tests\Unit;

use OneGbits\HostDoctor\Exceptions\BlockedTargetException;
use OneGbits\HostDoctor\Exceptions\InvalidTargetException;
use OneGbits\HostDoctor\HostDoctor;
use OneGbits\HostDoctor\Report\IssueCode;
use OneGbits\HostDoctor\Report\Status;
use OneGbits\HostDoctor\Security\TargetPolicy;
use OneGbits\HostDoctor\Tests\Support\FakeHttpProbe;
use OneGbits\HostDoctor\Tests\Support\FakeNetworkProbe;
use OneGbits\HostDoctor\Tests\Support\FakeTcpProbe;
use OneGbits\HostDoctor\Tests\Support\FakeTlsProbe;
use PHPUnit\Framework\TestCase;

class HostDoctorCheckTest extends TestCase
{
    private function doctor(
        array $config = [],
        ?FakeNetworkProbe $network = null,
        ?FakeTcpProbe $tcp = null,
        ?FakeTlsProbe $tls = null,
        ?FakeHttpProbe $http = null
    ): HostDoctor {
        return new HostDoctor(
            $config,
            $network ?? new FakeNetworkProbe(),
            $tcp ?? new FakeTcpProbe(),
            $tls ?? new FakeTlsProbe(),
            $http ?? new FakeHttpProbe(),
            new TargetPolicy(true, fn (string $host) => ['203.0.113.10'])
        );
    }

    public function test_full_check_on_healthy_https_url(): void
    {
        $report = $this->doctor()->check('https://example.com');

        $this->assertSame(Status::HEALTHY, $report->status);
        $this->assertSame(97, $report->score); // only CSP missing (-3)
        $this->assertSame(['network', 'ports', 'tls', 'http', 'security'], array_keys($report->checks));
        $this->assertSame(0, $report->exitCode());

        $this->assertTrue($report->hasIssue(IssueCode::SECURITY_HEADER_MISSING));
        $this->assertCount(1, $report->issues);

        $data = $report->toArray();
        $this->assertSame('1.0', $data['version']);
        $this->assertSame('url', $data['target']['type']);
        $this->assertSame('1gbits/hostdoctor-laravel', $data['metadata']['generator']);
        $this->assertTrue($data['metadata']['safe_mode']);
    }

    public function test_full_check_probes_both_web_ports_for_urls(): void
    {
        $report = $this->doctor()->check('https://example.com');

        $this->assertSame([80, 443], array_keys($report->checks['ports']));
    }

    public function test_http_url_skips_tls_check(): void
    {
        $report = $this->doctor()->check('http://example.com');

        $this->assertArrayNotHasKey('tls', $report->checks);
    }

    public function test_ip_with_port_runs_network_and_ports_only(): void
    {
        $report = $this->doctor()->check('203.0.113.10:22');

        $this->assertSame(['network', 'ports'], array_keys($report->checks));
        $this->assertSame([22], array_keys($report->checks['ports']));
        $this->assertSame(Status::HEALTHY, $report->status);
        $this->assertSame(100, $report->score);
    }

    public function test_expired_tls_and_500_degrade_the_report(): void
    {
        $doctor = $this->doctor(
            [],
            null,
            null,
            new FakeTlsProbe([
                'valid' => false,
                'failure' => 'expired',
                'certificate' => ['days_remaining' => -3],
            ]),
            new FakeHttpProbe(['status_code' => 500])
        );

        $report = $doctor->check('https://example.com');

        // TLS_EXPIRED (-25) + HTTP_UNEXPECTED_STATUS (-15) + CSP (-3) = 57
        $this->assertSame(57, $report->score);
        $this->assertSame(Status::DEGRADED, $report->status);
        $this->assertTrue($report->hasIssue(IssueCode::TLS_EXPIRED));
        $this->assertTrue($report->hasIssue(IssueCode::HTTP_UNEXPECTED_STATUS));
        $this->assertSame(2, $report->exitCode());
    }

    public function test_full_outage_is_critical(): void
    {
        $doctor = $this->doctor(
            [],
            null,
            new FakeTcpProbe([
                '80' => ['status' => 'closed', 'latency_ms' => null, 'error' => 'refused'],
                '443' => ['status' => 'closed', 'latency_ms' => null, 'error' => 'refused'],
            ]),
            new FakeTlsProbe(['enabled' => false, 'valid' => false, 'failure' => 'unreachable', 'error' => 'refused', 'certificate' => null, 'protocol' => null]),
            new FakeHttpProbe(['reachable' => false, 'status_code' => null, 'error' => 'refused', 'error_code' => 'refused', 'headers' => []])
        );

        $report = $doctor->check('https://example.com');

        // CONNECTION_REFUSED (-25) + TLS_UNAVAILABLE (-20) + HTTP_UNREACHABLE (-20)
        // + all 6 security headers missing (capped -10) = 25
        $this->assertSame(Status::CRITICAL, $report->status);
        $this->assertTrue($report->hasIssue(IssueCode::CONNECTION_REFUSED));
        $this->assertTrue($report->hasIssue(IssueCode::TLS_UNAVAILABLE));
        $this->assertTrue($report->hasIssue(IssueCode::HTTP_UNREACHABLE));
    }

    public function test_blocked_target_throws(): void
    {
        $this->expectException(BlockedTargetException::class);

        $this->doctor()->check('http://127.0.0.1');
    }

    public function test_blocked_resolved_host_throws(): void
    {
        $doctor = new HostDoctor(
            [],
            new FakeNetworkProbe(),
            new FakeTcpProbe(),
            new FakeTlsProbe(),
            new FakeHttpProbe(),
            new TargetPolicy(true, fn (string $host) => ['192.168.1.50'])
        );

        $this->expectException(BlockedTargetException::class);
        $doctor->check('https://internal.example.com');
    }

    public function test_invalid_target_throws(): void
    {
        $this->expectException(InvalidTargetException::class);

        $this->doctor()->check('ftp://example.com');
    }

    public function test_timeouts_are_retried(): void
    {
        $tcp = new FakeTcpProbe([
            '22' => ['status' => 'timeout', 'latency_ms' => null, 'error' => 'timed out'],
        ]);

        $doctor = $this->doctor(['retries' => 2], null, $tcp);
        $result = $doctor->port('example.com', 22);

        $this->assertSame('timeout', $result['status']);
        $this->assertSame(3, $tcp->calls); // 1 attempt + 2 retries
    }

    public function test_expected_status_option_flows_into_rules(): void
    {
        $doctor = $this->doctor([], null, null, null, new FakeHttpProbe(['status_code' => 204]));

        $report = $doctor->check('https://example.com', ['expected_status' => 200]);

        $this->assertTrue($report->hasIssue(IssueCode::HTTP_UNEXPECTED_STATUS));
    }

    public function test_request_headers_are_redacted_in_metadata(): void
    {
        $report = $this->doctor()->check('https://example.com', [
            'headers' => ['Authorization' => 'Bearer secret', 'Accept' => 'application/json'],
        ]);

        $this->assertSame('[REDACTED]', $report->metadata['request']['headers']['Authorization']);
        $this->assertSame('application/json', $report->metadata['request']['headers']['Accept']);
    }

    public function test_individual_doctors_return_normalized_data(): void
    {
        $doctor = $this->doctor();

        $http = $doctor->http('https://example.com');
        $this->assertSame(200, $http['status_code']);

        $redirects = $doctor->redirects('https://example.com');
        $this->assertSame(['count', 'loop', 'chain'], array_keys($redirects));

        $tls = $doctor->tls('example.com');
        $this->assertTrue($tls['valid']);

        $ports = $doctor->ports('example.com', [80, 443]);
        $this->assertSame([80, 443], array_keys($ports));

        $network = $doctor->network('example.com');
        $this->assertTrue($network['ipv6_available']);

        $security = $doctor->security('https://example.com');
        $this->assertTrue($security['reachable']);
        $this->assertFalse($security['headers']['csp']['present']);
        $this->assertTrue($security['headers']['hsts']['present']);
    }

    public function test_http_doctor_accepts_bare_host(): void
    {
        $http = $this->doctor()->http('example.com');

        $this->assertTrue($http['reachable']);
    }

    public function test_http_doctor_blocks_private_url(): void
    {
        $this->expectException(BlockedTargetException::class);

        $this->doctor()->http('http://192.168.0.1/admin');
    }

    public function test_with_config_overrides_and_keeps_probes(): void
    {
        $doctor = $this->doctor();
        $unsafe = $doctor->withConfig(['safe_mode' => false, 'timeout' => 1.5]);

        $this->assertTrue($doctor->config()['safe_mode']);
        $this->assertFalse($unsafe->config()['safe_mode']);
        $this->assertSame(1.5, $unsafe->config()['timeout']);

        // Now allowed because safe mode is off on the clone.
        $report = $unsafe->check('http://127.0.0.1');
        $this->assertInstanceOf(\OneGbits\HostDoctor\Report\Report::class, $report);
    }

    public function test_policy_is_passed_to_http_probe(): void
    {
        $http = new FakeHttpProbe();
        $doctor = $this->doctor([], null, null, null, $http);

        $doctor->check('https://example.com');

        $this->assertInstanceOf(TargetPolicy::class, $http->seenOptions['policy']);
        $this->assertSame('GET', $http->seenOptions['method']);
    }
}
