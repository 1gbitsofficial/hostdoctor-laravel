<?php

namespace OneGbits\HostDoctor\Tests\Support;

use OneGbits\HostDoctor\Contracts\NetworkProbe;

class FakeNetworkProbe implements NetworkProbe
{
    private array $result;

    public function __construct(array $result = [])
    {
        $this->result = $result + [
            'reachable' => true,
            'ipv4' => ['203.0.113.10'],
            'ipv6' => ['2001:db8::10'],
            'ipv4_available' => true,
            'ipv6_available' => true,
        ];
    }

    public function resolve(string $host): array
    {
        return $this->result;
    }
}
