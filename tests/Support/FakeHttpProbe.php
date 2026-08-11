<?php

namespace OneGbits\HostDoctor\Tests\Support;

use OneGbits\HostDoctor\Contracts\HttpProbe;

class FakeHttpProbe implements HttpProbe
{
    private array $result;

    public array $seenOptions = [];

    public int $calls = 0;

    public function __construct(array $result = [])
    {
        $this->result = $result + [
            'reachable' => true,
            'status_code' => 200,
            'response_time_ms' => 184,
            'protocol' => 'HTTP/2',
            'final_url' => 'https://example.com/',
            'redirects' => 0,
            'redirect_chain' => [['url' => 'https://example.com/', 'status' => 200]],
            'redirect_loop' => false,
            'redirects_exceeded' => false,
            'blocked_redirect' => null,
            'headers' => [
                'strict-transport-security' => 'max-age=63072000',
                'x-content-type-options' => 'nosniff',
                'x-frame-options' => 'DENY',
                'referrer-policy' => 'no-referrer',
                'permissions-policy' => 'geolocation=()',
            ],
            'timing' => ['dns_ms' => 10, 'tcp_connect_ms' => 20, 'tls_handshake_ms' => 30, 'ttfb_ms' => 150, 'total_ms' => 184],
            'truncated' => false,
            'error' => null,
            'error_code' => null,
        ];
    }

    public function fetch(string $url, array $options = []): array
    {
        $this->calls++;
        $this->seenOptions = $options;

        return $this->result;
    }
}
