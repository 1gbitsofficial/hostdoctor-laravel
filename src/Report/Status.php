<?php

namespace OneGbits\HostDoctor\Report;

final class Status
{
    public const HEALTHY = 'healthy';
    public const WARNING = 'warning';
    public const DEGRADED = 'degraded';
    public const CRITICAL = 'critical';

    /**
     * CLI/CI exit code for a status: 0 healthy, 1 warning, 2 degraded/critical.
     * (3 is reserved for internal errors.)
     */
    public static function exitCode(string $status): int
    {
        switch ($status) {
            case self::HEALTHY:
                return 0;
            case self::WARNING:
                return 1;
            default:
                return 2;
        }
    }
}
