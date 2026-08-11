<?php

namespace OneGbits\HostDoctor\Tests\Unit;

use OneGbits\HostDoctor\Analysis\Scorer;
use OneGbits\HostDoctor\HostDoctor;
use OneGbits\HostDoctor\Report\Issue;
use OneGbits\HostDoctor\Report\IssueCode;
use OneGbits\HostDoctor\Report\Severity;
use OneGbits\HostDoctor\Report\Status;
use PHPUnit\Framework\TestCase;

class ScorerTest extends TestCase
{
    private Scorer $scorer;
    private array $config;

    protected function setUp(): void
    {
        $this->scorer = new Scorer();
        $this->config = HostDoctor::defaultConfig();
    }

    public function test_no_issues_scores_100_healthy(): void
    {
        $score = $this->scorer->score([], $this->config);

        $this->assertSame(100, $score);
        $this->assertSame(Status::HEALTHY, $this->scorer->status($score, [], $this->config));
    }

    public function test_configured_deductions_apply(): void
    {
        $issues = [
            new Issue(IssueCode::TLS_EXPIRING_SOON, Severity::WARNING, 'expiring', 'tls'),  // -5
            new Issue(IssueCode::IPV6_UNAVAILABLE, Severity::INFO, 'no ipv6', 'network'),   // -2
        ];

        $this->assertSame(93, $this->scorer->score($issues, $this->config));
    }

    public function test_security_header_deductions_use_per_header_table_and_cap(): void
    {
        $missing = fn (string $key) => new Issue(
            IssueCode::SECURITY_HEADER_MISSING,
            Severity::WARNING,
            'missing',
            'security',
            ['key' => $key]
        );

        // csp (3) + hsts (3) = 6
        $this->assertSame(94, $this->scorer->score([$missing('csp'), $missing('hsts')], $this->config));

        // All six headers = 11 raw, capped at 10.
        $all = array_map($missing, ['csp', 'hsts', 'x_content_type_options', 'x_frame_options', 'referrer_policy', 'permissions_policy']);
        $this->assertSame(90, $this->scorer->score($all, $this->config));
    }

    public function test_score_is_clamped_to_zero(): void
    {
        $issues = array_fill(0, 10, new Issue(IssueCode::TLS_EXPIRED, Severity::CRITICAL, 'expired', 'tls'));

        $this->assertSame(0, $this->scorer->score($issues, $this->config));
    }

    public function test_unknown_code_falls_back_to_severity_deduction(): void
    {
        $issues = [new Issue('SOMETHING_NEW', Severity::CRITICAL, 'x', null)];

        $this->assertSame(85, $this->scorer->score($issues, $this->config));
    }

    public function test_status_thresholds(): void
    {
        $this->assertSame(Status::HEALTHY, $this->scorer->status(90, [], $this->config));
        $this->assertSame(Status::WARNING, $this->scorer->status(89, [], $this->config));
        $this->assertSame(Status::WARNING, $this->scorer->status(75, [], $this->config));
        $this->assertSame(Status::DEGRADED, $this->scorer->status(74, [], $this->config));
        $this->assertSame(Status::DEGRADED, $this->scorer->status(50, [], $this->config));
        $this->assertSame(Status::CRITICAL, $this->scorer->status(49, [], $this->config));
    }

    public function test_critical_issue_caps_status_at_degraded(): void
    {
        $critical = [new Issue(IssueCode::TLS_EXPIRED, Severity::CRITICAL, 'expired', 'tls')];

        $this->assertSame(Status::DEGRADED, $this->scorer->status(95, $critical, $this->config));
        $this->assertSame(Status::DEGRADED, $this->scorer->status(80, $critical, $this->config));
        $this->assertSame(Status::CRITICAL, $this->scorer->status(30, $critical, $this->config));
    }

    public function test_warning_issue_does_not_cap_status(): void
    {
        $warning = [new Issue(IssueCode::HTTP_TOO_SLOW, Severity::WARNING, 'slow', 'http')];

        $this->assertSame(Status::HEALTHY, $this->scorer->status(95, $warning, $this->config));
    }

    public function test_custom_scoring_config_overrides_defaults(): void
    {
        $config = $this->config;
        $config['scoring']['deductions']['TLS_EXPIRING_SOON'] = 30;

        $issues = [new Issue(IssueCode::TLS_EXPIRING_SOON, Severity::WARNING, 'expiring', 'tls')];

        $this->assertSame(70, $this->scorer->score($issues, $config));
    }
}
