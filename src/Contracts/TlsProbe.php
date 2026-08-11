<?php

namespace OneGbits\HostDoctor\Contracts;

interface TlsProbe
{
    /**
     * Inspect the TLS endpoint at host:port.
     *
     * Options: connect_ip (string), ca_file (string|null).
     *
     * @return array{
     *     enabled: bool,
     *     valid: bool,
     *     hostname_match: bool|null,
     *     protocol: string|null,
     *     certificate: array|null,
     *     failure: string|null,   // "expired" | "hostname_mismatch" | "untrusted" | "unreachable" | "timeout"
     *     error: string|null
     * }
     */
    public function inspect(string $host, int $port, float $timeout, array $options = []): array;
}
