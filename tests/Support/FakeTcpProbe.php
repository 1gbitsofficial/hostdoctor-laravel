<?php

namespace OneGbits\HostDoctor\Tests\Support;

use OneGbits\HostDoctor\Contracts\TcpProbe;

class FakeTcpProbe implements TcpProbe
{
    /** @var array<string, array> */
    private array $byPort;

    public int $calls = 0;

    /**
     * @param  array<int|string, array>  $byPort  port => partial result
     */
    public function __construct(array $byPort = [])
    {
        $this->byPort = $byPort;
    }

    public function connect(string $host, int $port, float $timeout, array $options = []): array
    {
        $this->calls++;

        $overrides = $this->byPort[(string) $port] ?? $this->byPort[$port] ?? [];

        return $overrides + [
            'port' => $port,
            'status' => 'open',
            'latency_ms' => 12,
            'error' => null,
        ];
    }
}
