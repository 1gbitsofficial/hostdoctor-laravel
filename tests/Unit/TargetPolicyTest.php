<?php

namespace OneGbits\HostDoctor\Tests\Unit;

use OneGbits\HostDoctor\Exceptions\BlockedTargetException;
use OneGbits\HostDoctor\Security\TargetPolicy;
use PHPUnit\Framework\TestCase;

class TargetPolicyTest extends TestCase
{
    public function test_blocks_private_and_reserved_ips_in_safe_mode(): void
    {
        $policy = new TargetPolicy(true);

        $blocked = [
            '127.0.0.1',
            '127.8.8.8',
            '10.0.0.5',
            '172.16.0.1',
            '172.31.255.255',
            '192.168.1.1',
            '169.254.169.254', // cloud metadata
            '100.64.0.1',
            '0.0.0.0',
            '224.0.0.1',
            '255.255.255.255',
            '::1',
            '::',
            'fe80::1',
            'fc00::1',
            'fd12:3456::1',
            'ff02::1',
            '::ffff:127.0.0.1', // IPv4-mapped loopback
            '::ffff:192.168.1.1',
        ];

        foreach ($blocked as $ip) {
            $this->assertFalse($policy->isAllowedIp($ip), "{$ip} should be blocked");
        }
    }

    public function test_allows_public_ips_in_safe_mode(): void
    {
        $policy = new TargetPolicy(true);

        foreach (['1.1.1.1', '8.8.8.8', '203.0.113.10', '2606:4700::1111', '172.32.0.1', '9.255.255.255'] as $ip) {
            $this->assertTrue($policy->isAllowedIp($ip), "{$ip} should be allowed");
        }
    }

    public function test_blocks_localhost_hostnames(): void
    {
        $policy = new TargetPolicy(true);

        $this->assertFalse($policy->isAllowedHost('localhost'));
        $this->assertFalse($policy->isAllowedHost('foo.localhost'));
        $this->assertFalse($policy->isAllowedHost('printer.local'));
        $this->assertFalse($policy->isAllowedHost('db.internal'));
    }

    public function test_blocks_host_when_any_resolved_ip_is_private(): void
    {
        $policy = new TargetPolicy(true, fn (string $host) => ['203.0.113.10', '10.0.0.5']);

        $this->assertFalse($policy->isAllowedHost('evil.example.com'));
    }

    public function test_allows_host_resolving_to_public_ips_and_exposes_them(): void
    {
        $policy = new TargetPolicy(true, fn (string $host) => ['203.0.113.10']);

        $inspection = $policy->inspect('example.com');

        $this->assertTrue($inspection['allowed']);
        $this->assertSame(['203.0.113.10'], $inspection['ips']);
    }

    public function test_unresolvable_host_is_allowed(): void
    {
        $policy = new TargetPolicy(true, fn (string $host) => []);

        $this->assertTrue($policy->isAllowedHost('does-not-exist.example.com'));
    }

    public function test_safe_mode_off_allows_everything(): void
    {
        $policy = new TargetPolicy(false);

        $this->assertTrue($policy->isAllowedIp('127.0.0.1'));
        $this->assertTrue($policy->isAllowedHost('localhost'));
    }

    public function test_assert_allowed_throws_blocked_target_exception(): void
    {
        $policy = new TargetPolicy(true);

        $this->expectException(BlockedTargetException::class);
        $policy->assertAllowed('127.0.0.1');
    }
}
