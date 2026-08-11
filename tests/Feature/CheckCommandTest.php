<?php

namespace OneGbits\HostDoctor\Tests\Feature;

use Illuminate\Support\Facades\Artisan;
use OneGbits\HostDoctor\Report\Issue;
use OneGbits\HostDoctor\Report\IssueCode;
use OneGbits\HostDoctor\Report\Report;
use OneGbits\HostDoctor\Report\Severity;
use OneGbits\HostDoctor\Report\Status;
use OneGbits\HostDoctor\Tests\Support\FakeHostDoctor;
use OneGbits\HostDoctor\Tests\TestCase;

class CheckCommandTest extends TestCase
{
    private function bindFake(string $status = Status::HEALTHY, int $score = 97, array $issues = []): FakeHostDoctor
    {
        $report = new Report(
            ['input' => 'https://example.com', 'type' => 'url', 'host' => 'example.com', 'port' => null, 'scheme' => 'https', 'url' => 'https://example.com/'],
            $status,
            $score,
            '2026-08-11T10:00:00Z',
            684,
            [
                'network' => ['reachable' => true, 'ipv4' => ['203.0.113.10'], 'ipv6' => [], 'ipv4_available' => true, 'ipv6_available' => false],
                'ports' => ['443' => ['port' => 443, 'status' => 'open', 'latency_ms' => 11, 'error' => null]],
                'tls' => ['enabled' => true, 'valid' => true, 'hostname_match' => true, 'protocol' => 'TLSv1.3', 'certificate' => ['days_remaining' => 49], 'failure' => null, 'error' => null],
                'http' => ['reachable' => true, 'status_code' => 200, 'response_time_ms' => 184, 'protocol' => 'HTTP/2', 'redirects' => 1, 'final_url' => 'https://example.com/', 'redirect_chain' => [], 'redirect_loop' => false, 'redirects_exceeded' => false, 'blocked_redirect' => null, 'headers' => [], 'timing' => null, 'truncated' => false, 'error' => null, 'error_code' => null],
                'security' => ['https' => true, 'headers' => ['csp' => ['header' => 'Content-Security-Policy', 'present' => false, 'value' => null]]],
            ],
            $issues,
            ['generator' => '1gbits/hostdoctor-laravel']
        );

        $fake = new FakeHostDoctor($report);

        $this->app->instance('hostdoctor', $fake);

        return $fake;
    }

    public function test_healthy_report_exits_zero_and_prints_summary(): void
    {
        $this->bindFake();

        $exit = Artisan::call('hostdoctor:check', ['target' => 'https://example.com']);
        $output = Artisan::output();

        $this->assertSame(0, $exit);
        $this->assertStringContainsString('HostDoctor', $output);
        $this->assertStringContainsString('97/100', $output);
        $this->assertStringContainsString('HEALTHY', $output);
        $this->assertStringContainsString('TLSv1.3', $output);
    }

    public function test_issues_are_listed(): void
    {
        $this->bindFake(Status::WARNING, 84, [
            new Issue(IssueCode::SECURITY_HEADER_MISSING, Severity::WARNING, 'Content-Security-Policy header is missing', 'security', ['key' => 'csp']),
        ]);

        $exit = Artisan::call('hostdoctor:check', ['target' => 'https://example.com']);
        $output = Artisan::output();

        $this->assertSame(1, $exit);
        $this->assertStringContainsString('SECURITY_HEADER_MISSING', $output);
        $this->assertStringContainsString('Content-Security-Policy header is missing', $output);
    }

    public function test_degraded_report_exits_two(): void
    {
        $this->bindFake(Status::DEGRADED, 57);

        $this->assertSame(2, Artisan::call('hostdoctor:check', ['target' => 'https://example.com']));
    }

    public function test_json_output_is_valid_and_schema_shaped(): void
    {
        $this->bindFake();

        $exit = Artisan::call('hostdoctor:check', ['target' => 'https://example.com', '--json' => true]);
        $decoded = json_decode(Artisan::output(), true);

        $this->assertSame(0, $exit);
        $this->assertIsArray($decoded);
        $this->assertSame('1.0', $decoded['version']);
        $this->assertSame('healthy', $decoded['status']);
        $this->assertSame(97, $decoded['score']);
    }

    public function test_options_are_forwarded(): void
    {
        $fake = $this->bindFake();

        Artisan::call('hostdoctor:check', [
            'target' => 'https://example.com',
            '--timeout' => '2.5',
            '--expect' => ['200', '204'],
            '--ports' => ['80', '443'],
        ]);

        $this->assertSame('https://example.com', $fake->lastTarget);
        $this->assertSame(2.5, $fake->lastOptions['timeout']);
        $this->assertSame([200, 204], $fake->lastOptions['expected_status']);
        $this->assertSame([80, 443], $fake->lastOptions['ports']);
    }

    public function test_invalid_target_exits_three(): void
    {
        // Real HostDoctor from the container: parsing fails before any I/O.
        $exit = Artisan::call('hostdoctor:check', ['target' => 'ftp://example.com']);

        $this->assertSame(3, $exit);
        $this->assertStringContainsString('Unsupported URL scheme', Artisan::output());
    }

    public function test_blocked_target_exits_three_with_safe_mode_message(): void
    {
        $exit = Artisan::call('hostdoctor:check', ['target' => 'http://127.0.0.1']);

        $this->assertSame(3, $exit);
        $this->assertStringContainsString('safe mode', Artisan::output());
    }
}
