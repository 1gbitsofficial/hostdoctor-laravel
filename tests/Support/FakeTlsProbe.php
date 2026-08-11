<?php

namespace OneGbits\HostDoctor\Tests\Support;

use OneGbits\HostDoctor\Contracts\TlsProbe;

class FakeTlsProbe implements TlsProbe
{
    private array $result;

    public function __construct(array $result = [])
    {
        $this->result = $result + [
            'enabled' => true,
            'valid' => true,
            'hostname_match' => true,
            'protocol' => 'TLSv1.3',
            'certificate' => [
                'subject' => 'example.com',
                'issuer' => "Let's Encrypt",
                'valid_from' => '2026-07-01T00:00:00Z',
                'valid_until' => '2026-09-29T23:59:59Z',
                'days_remaining' => 49,
                'san' => ['example.com', 'www.example.com'],
            ],
            'failure' => null,
            'error' => null,
        ];
    }

    public function inspect(string $host, int $port, float $timeout, array $options = []): array
    {
        return $this->result;
    }
}
