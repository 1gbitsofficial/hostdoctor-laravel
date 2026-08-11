<?php

namespace OneGbits\HostDoctor\Report;

use Illuminate\Contracts\Support\Arrayable;
use Illuminate\Contracts\Support\Jsonable;
use JsonSerializable;

/**
 * The normalized result of a full check. The array/JSON shape follows the
 * HostDoctor report schema (version 1.0) and is intended to be identical
 * across HostDoctor SDKs.
 */
final class Report implements Arrayable, Jsonable, JsonSerializable
{
    public const SCHEMA_VERSION = '1.0';

    /** @var array<string, mixed> */
    public array $target;

    public string $status;
    public int $score;
    public string $startedAt;
    public int $durationMs;

    /** @var array<string, array> */
    public array $checks;

    /** @var Issue[] */
    public array $issues;

    /** @var array<string, mixed> */
    public array $metadata;

    /**
     * @param  Issue[]  $issues
     */
    public function __construct(
        array $target,
        string $status,
        int $score,
        string $startedAt,
        int $durationMs,
        array $checks,
        array $issues,
        array $metadata = []
    ) {
        $this->target = $target;
        $this->status = $status;
        $this->score = $score;
        $this->startedAt = $startedAt;
        $this->durationMs = $durationMs;
        $this->checks = $checks;
        $this->issues = $issues;
        $this->metadata = $metadata;
    }

    public function isHealthy(): bool
    {
        return $this->status === Status::HEALTHY;
    }

    public function hasIssue(string $code): bool
    {
        foreach ($this->issues as $issue) {
            if ($issue->code === $code) {
                return true;
            }
        }

        return false;
    }

    /**
     * @return Issue[]
     */
    public function issuesBySeverity(string $severity): array
    {
        return array_values(array_filter(
            $this->issues,
            fn (Issue $issue) => $issue->severity === $severity
        ));
    }

    /**
     * Suggested process exit code (0 healthy, 1 warning, 2 degraded/critical).
     */
    public function exitCode(): int
    {
        return Status::exitCode($this->status);
    }

    public function check(string $name): ?array
    {
        return $this->checks[$name] ?? null;
    }

    public function toArray(): array
    {
        return [
            'version' => self::SCHEMA_VERSION,
            'target' => $this->target,
            'status' => $this->status,
            'score' => $this->score,
            'started_at' => $this->startedAt,
            'duration_ms' => $this->durationMs,
            'checks' => $this->checks,
            'issues' => array_map(fn (Issue $issue) => $issue->toArray(), $this->issues),
            'metadata' => $this->metadata,
        ];
    }

    public function jsonSerialize(): array
    {
        return $this->toArray();
    }

    public function toJson($options = 0): string
    {
        return json_encode($this->toArray(), $options | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    }
}
