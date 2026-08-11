<?php

namespace OneGbits\HostDoctor\Contracts;

interface TcpProbe
{
    /**
     * Attempt a TCP connection.
     *
     * Options: connect_ip (string, connect to this address instead of the
     * hostname — used by safe mode to pin the validated IP).
     *
     * @return array{
     *     port: int,
     *     status: string,      // "open" | "closed" | "timeout"
     *     latency_ms: int|null,
     *     error: string|null
     * }
     */
    public function connect(string $host, int $port, float $timeout, array $options = []): array;
}
