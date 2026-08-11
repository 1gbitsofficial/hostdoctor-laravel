<?php

namespace OneGbits\HostDoctor\Probes;

use OneGbits\HostDoctor\Contracts\TcpProbe;

class StreamTcpProbe implements TcpProbe
{
    public function connect(string $host, int $port, float $timeout, array $options = []): array
    {
        $connectHost = $options['connect_ip'] ?? $host;
        $address = 'tcp://' . $this->wrap($connectHost) . ':' . $port;

        $errno = 0;
        $errstr = '';

        $start = microtime(true);
        $stream = @stream_socket_client($address, $errno, $errstr, $timeout);
        $elapsed = (int) round((microtime(true) - $start) * 1000);

        if (is_resource($stream)) {
            fclose($stream);

            return [
                'port' => $port,
                'status' => 'open',
                'latency_ms' => $elapsed,
                'error' => null,
            ];
        }

        $timedOut = $elapsed >= (int) ($timeout * 1000) - 50
            || stripos($errstr, 'timed out') !== false
            || stripos($errstr, 'timeout') !== false;

        return [
            'port' => $port,
            'status' => $timedOut ? 'timeout' : 'closed',
            'latency_ms' => null,
            'error' => $errstr !== '' ? $errstr : "Connection failed (errno {$errno})",
        ];
    }

    private function wrap(string $host): string
    {
        return str_contains($host, ':') ? '[' . $host . ']' : $host;
    }
}
