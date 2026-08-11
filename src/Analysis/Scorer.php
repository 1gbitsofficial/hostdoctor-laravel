<?php

namespace OneGbits\HostDoctor\Analysis;

use OneGbits\HostDoctor\Report\Issue;
use OneGbits\HostDoctor\Report\IssueCode;
use OneGbits\HostDoctor\Report\Severity;
use OneGbits\HostDoctor\Report\Status;

/**
 * Turns a list of issues into a 0-100 health score and a status label.
 */
class Scorer
{
    private const SEVERITY_FALLBACK = [
        Severity::CRITICAL => 15,
        Severity::WARNING => 5,
        Severity::INFO => 0,
    ];

    /**
     * @param  Issue[]  $issues
     */
    public function score(array $issues, array $config): int
    {
        $scoring = $config['scoring'] ?? [];
        $deductions = $scoring['deductions'] ?? [];
        $securityDeductions = $scoring['security_deductions'] ?? [];
        $securityCap = (int) ($scoring['security_cap'] ?? 10);

        $score = 100;
        $securityTotal = 0;

        foreach ($issues as $issue) {
            if ($issue->code === IssueCode::SECURITY_HEADER_MISSING) {
                $key = $issue->context['key'] ?? null;
                $securityTotal += (int) ($securityDeductions[$key] ?? 2);

                continue;
            }

            $score -= (int) ($deductions[$issue->code] ?? self::SEVERITY_FALLBACK[$issue->severity] ?? 5);
        }

        $score -= min($securityTotal, $securityCap);

        return max(0, min(100, $score));
    }

    /**
     * @param  Issue[]  $issues
     */
    public function status(int $score, array $issues, array $config): string
    {
        $thresholds = $config['scoring']['status_thresholds'] ?? [];

        $healthy = (int) ($thresholds['healthy'] ?? 90);
        $warning = (int) ($thresholds['warning'] ?? 75);
        $degraded = (int) ($thresholds['degraded'] ?? 50);

        if ($score >= $healthy) {
            $status = Status::HEALTHY;
        } elseif ($score >= $warning) {
            $status = Status::WARNING;
        } elseif ($score >= $degraded) {
            $status = Status::DEGRADED;
        } else {
            $status = Status::CRITICAL;
        }

        // A check with any critical issue is never reported better than degraded.
        if (in_array($status, [Status::HEALTHY, Status::WARNING], true)) {
            foreach ($issues as $issue) {
                if ($issue->severity === Severity::CRITICAL) {
                    return Status::DEGRADED;
                }
            }
        }

        return $status;
    }
}
