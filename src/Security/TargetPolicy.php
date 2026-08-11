<?php

namespace OneGbits\HostDoctor\Security;

use OneGbits\HostDoctor\Exceptions\BlockedTargetException;

/**
 * Safe-mode SSRF guard.
 *
 * Decides whether a host may be probed. In safe mode, hosts that are — or
 * resolve to — loopback, link-local, private or otherwise reserved addresses
 * are rejected. A host is rejected if ANY of its resolved addresses is
 * blocked, so split-horizon / rebinding tricks cannot smuggle a private IP
 * past the check.
 */
class TargetPolicy
{
    private const BLOCKED_IPV4_CIDRS = [
        '0.0.0.0/8',          // "this network"
        '10.0.0.0/8',         // private
        '100.64.0.0/10',      // carrier-grade NAT
        '127.0.0.0/8',        // loopback
        '169.254.0.0/16',     // link-local (incl. cloud metadata)
        '172.16.0.0/12',      // private
        '192.0.0.0/24',       // IETF protocol assignments
        '192.168.0.0/16',     // private
        '198.18.0.0/15',      // benchmarking
        '224.0.0.0/4',        // multicast
        '240.0.0.0/4',        // reserved (incl. 255.255.255.255)
    ];

    private const BLOCKED_IPV6_CIDRS = [
        '::/128',             // unspecified
        '::1/128',            // loopback
        'fc00::/7',           // unique local
        'fe80::/10',          // link-local
        'ff00::/8',           // multicast
    ];

    private const BLOCKED_HOST_SUFFIXES = ['.localhost', '.local', '.internal'];

    private bool $safeMode;

    /** @var callable(string): array|null */
    private $resolver;

    /**
     * @param  callable|null  $resolver  Custom host-to-IPs resolver, mainly for testing:
     *                                   fn (string $host): string[]
     */
    public function __construct(bool $safeMode = true, ?callable $resolver = null)
    {
        $this->safeMode = $safeMode;
        $this->resolver = $resolver;
    }

    public function safeMode(): bool
    {
        return $this->safeMode;
    }

    /**
     * @return array{allowed: bool, ips: string[]}
     */
    public function inspect(string $host): array
    {
        $host = strtolower(trim($host, '[]'));

        if (! $this->safeMode) {
            return ['allowed' => true, 'ips' => []];
        }

        if ($this->isBlockedHostname($host)) {
            return ['allowed' => false, 'ips' => []];
        }

        if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
            return ['allowed' => $this->isAllowedIp($host), 'ips' => [$host]];
        }

        $ips = $this->resolve($host);

        foreach ($ips as $ip) {
            if (! $this->isAllowedIp($ip)) {
                return ['allowed' => false, 'ips' => []];
            }
        }

        return ['allowed' => true, 'ips' => $ips];
    }

    public function isAllowedHost(string $host): bool
    {
        return $this->inspect($host)['allowed'];
    }

    public function assertAllowed(string $host): void
    {
        if (! $this->isAllowedHost($host)) {
            throw new BlockedTargetException($host);
        }
    }

    public function isAllowedIp(string $ip): bool
    {
        if (! $this->safeMode) {
            return true;
        }

        $binary = @inet_pton($ip);

        if ($binary === false) {
            return false;
        }

        // IPv4-mapped IPv6 (::ffff:a.b.c.d): judge the embedded IPv4 address.
        if (strlen($binary) === 16 && substr($binary, 0, 12) === str_repeat("\x00", 10) . "\xff\xff") {
            return $this->isAllowedIp(inet_ntop(substr($binary, 12)));
        }

        $cidrs = strlen($binary) === 4 ? self::BLOCKED_IPV4_CIDRS : self::BLOCKED_IPV6_CIDRS;

        foreach ($cidrs as $cidr) {
            if ($this->ipInCidr($binary, $cidr)) {
                return false;
            }
        }

        return true;
    }

    private function isBlockedHostname(string $host): bool
    {
        if ($host === 'localhost') {
            return true;
        }

        foreach (self::BLOCKED_HOST_SUFFIXES as $suffix) {
            if (str_ends_with($host, $suffix)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @return string[]
     */
    private function resolve(string $host): array
    {
        if ($this->resolver !== null) {
            return array_values((array) ($this->resolver)($host));
        }

        $ips = [];

        foreach ((array) @dns_get_record($host, DNS_A) as $record) {
            if (isset($record['ip'])) {
                $ips[] = $record['ip'];
            }
        }

        foreach ((array) @dns_get_record($host, DNS_AAAA) as $record) {
            if (isset($record['ipv6'])) {
                $ips[] = $record['ipv6'];
            }
        }

        if ($ips === []) {
            $fallback = gethostbyname($host);

            if ($fallback !== $host) {
                $ips[] = $fallback;
            }
        }

        return $ips;
    }

    private function ipInCidr(string $ipBinary, string $cidr): bool
    {
        [$subnet, $bits] = explode('/', $cidr);

        $subnetBinary = inet_pton($subnet);

        if ($subnetBinary === false || strlen($ipBinary) !== strlen($subnetBinary)) {
            return false;
        }

        $bits = (int) $bits;
        $fullBytes = intdiv($bits, 8);
        $remainder = $bits % 8;

        if ($fullBytes > 0 && substr($ipBinary, 0, $fullBytes) !== substr($subnetBinary, 0, $fullBytes)) {
            return false;
        }

        if ($remainder === 0) {
            return true;
        }

        $mask = (0xFF << (8 - $remainder)) & 0xFF;

        return (ord($ipBinary[$fullBytes]) & $mask) === (ord($subnetBinary[$fullBytes]) & $mask);
    }
}
