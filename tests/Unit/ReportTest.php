<?php

namespace OneGbits\HostDoctor\Tests\Unit;

use OneGbits\HostDoctor\Report\Issue;
use OneGbits\HostDoctor\Report\IssueCode;
use OneGbits\HostDoctor\Report\Report;
use OneGbits\HostDoctor\Report\Severity;
use OneGbits\HostDoctor\Report\Status;
use PHPUnit\Framework\TestCase;

class ReportTest extends TestCase
{
    private function report(string $status = Status::HEALTHY, array $issues = []): Report
    {
        return new Report(
            ['input' => 'https://example.com', 'type' => 'url', 'host' => 'example.com', 'port' => null, 'scheme' => 'https', 'url' => 'https://example.com/'],
            $status,
            91,
            '2026-08-11T10:00:00Z',
            684,
            ['network' => ['reachable' => true]],
            $issues,
            ['generator' => '1gbits/hostdoctor-laravel']
        );
    }

    public function test_array_shape_follows_schema(): void
    {
        $data = $this->report()->toArray();

        $this->assertSame(
            ['version', 'target', 'status', 'score', 'started_at', 'duration_ms', 'checks', 'issues', 'metadata'],
            array_keys($data)
        );
        $this->assertSame('1.0', $data['version']);
        $this->assertSame(91, $data['score']);
    }

    public function test_issues_are_serialized(): void
    {
        $report = $this->report(Status::WARNING, [
            new Issue(IssueCode::TLS_EXPIRING_SOON, Severity::WARNING, 'TLS certificate expires in 8 day(s)', 'tls', ['days_remaining' => 8]),
        ]);

        $data = $report->toArray();

        $this->assertSame('TLS_EXPIRING_SOON', $data['issues'][0]['code']);
        $this->assertSame('warning', $data['issues'][0]['severity']);
        $this->assertSame(['days_remaining' => 8], $data['issues'][0]['context']);
    }

    public function test_json_round_trip(): void
    {
        $decoded = json_decode($this->report()->toJson(), true);

        $this->assertSame('healthy', $decoded['status']);
        $this->assertSame('https://example.com', $decoded['target']['input']);
    }

    public function test_helpers(): void
    {
        $report = $this->report(Status::WARNING, [
            new Issue(IssueCode::TLS_EXPIRING_SOON, Severity::WARNING, 'x', 'tls'),
            new Issue(IssueCode::IPV6_UNAVAILABLE, Severity::INFO, 'y', 'network'),
        ]);

        $this->assertFalse($report->isHealthy());
        $this->assertTrue($report->hasIssue(IssueCode::TLS_EXPIRING_SOON));
        $this->assertFalse($report->hasIssue(IssueCode::TLS_EXPIRED));
        $this->assertCount(1, $report->issuesBySeverity(Severity::INFO));
        $this->assertSame(['reachable' => true], $report->check('network'));
        $this->assertNull($report->check('tls'));
    }

    public function test_exit_codes(): void
    {
        $this->assertSame(0, $this->report(Status::HEALTHY)->exitCode());
        $this->assertSame(1, $this->report(Status::WARNING)->exitCode());
        $this->assertSame(2, $this->report(Status::DEGRADED)->exitCode());
        $this->assertSame(2, $this->report(Status::CRITICAL)->exitCode());
    }
}
