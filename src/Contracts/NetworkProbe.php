<?php

namespace OneGbits\HostDoctor\Contracts;

interface NetworkProbe
{
    /**
     * Resolve a host's IPv4/IPv6 addresses.
     *
     * @return array{
     *     reachable: bool,
     *     ipv4: string[],
     *     ipv6: string[],
     *     ipv4_available: bool,
     *     ipv6_available: bool
     * }
     */
    public function resolve(string $host): array;
}
