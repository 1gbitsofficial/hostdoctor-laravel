<?php

namespace OneGbits\HostDoctor\Tests\Unit;

use OneGbits\HostDoctor\Exceptions\InvalidTargetException;
use OneGbits\HostDoctor\Support\Target;
use PHPUnit\Framework\TestCase;

class TargetTest extends TestCase
{
    public function test_parses_https_url(): void
    {
        $t = Target::parse('https://Example.com/path?x=1');

        $this->assertSame(Target::TYPE_URL, $t->type);
        $this->assertSame('example.com', $t->host);
        $this->assertSame('https', $t->scheme);
        $this->assertNull($t->port);
        $this->assertSame(443, $t->effectivePort());
        $this->assertSame('https://example.com/path?x=1', $t->url());
        $this->assertFalse($t->hostIsIp);
    }

    public function test_parses_http_url_with_port(): void
    {
        $t = Target::parse('http://example.com:8080/');

        $this->assertSame(8080, $t->port);
        $this->assertSame(8080, $t->effectivePort());
        $this->assertSame([8080], $t->defaultPorts());
        $this->assertSame('http://example.com:8080/', $t->url());
    }

    public function test_parses_bare_host(): void
    {
        $t = Target::parse('example.com');

        $this->assertSame(Target::TYPE_HOST, $t->type);
        $this->assertNull($t->scheme);
        $this->assertNull($t->effectivePort());
        $this->assertSame([80, 443], $t->defaultPorts());
        $this->assertSame('https://example.com/', $t->url(true));
        $this->assertSame('http://example.com/', $t->url(false));
    }

    public function test_parses_host_with_port(): void
    {
        $t = Target::parse('example.com:8443');

        $this->assertSame(Target::TYPE_HOST, $t->type);
        $this->assertSame(8443, $t->port);
        $this->assertSame([8443], $t->defaultPorts());
    }

    public function test_parses_ipv4(): void
    {
        $t = Target::parse('203.0.113.10');

        $this->assertSame(Target::TYPE_IP, $t->type);
        $this->assertTrue($t->hostIsIp);
        $this->assertSame(4, $t->ipVersion);
        $this->assertSame([80, 443], $t->defaultPorts());
    }

    public function test_parses_ipv4_with_port(): void
    {
        $t = Target::parse('203.0.113.10:22');

        $this->assertSame(Target::TYPE_IP, $t->type);
        $this->assertSame(22, $t->port);
        $this->assertSame([22], $t->defaultPorts());
    }

    public function test_parses_bare_ipv6(): void
    {
        $t = Target::parse('2001:db8::10');

        $this->assertSame(Target::TYPE_IP, $t->type);
        $this->assertSame(6, $t->ipVersion);
    }

    public function test_parses_bracketed_ipv6_with_port(): void
    {
        $t = Target::parse('[2001:db8::10]:22');

        $this->assertSame(Target::TYPE_IP, $t->type);
        $this->assertSame('2001:db8::10', $t->host);
        $this->assertSame(22, $t->port);
        $this->assertSame('[2001:db8::10]', $t->hostForUrl());
    }

    public function test_url_target_default_ports_include_both_web_ports(): void
    {
        $this->assertSame([80, 443], Target::parse('https://example.com')->defaultPorts());
    }

    public function test_rejects_empty_target(): void
    {
        $this->expectException(InvalidTargetException::class);
        Target::parse('   ');
    }

    public function test_rejects_unsupported_scheme(): void
    {
        $this->expectException(InvalidTargetException::class);
        Target::parse('ftp://example.com');
    }

    public function test_rejects_host_with_path_and_hints_url(): void
    {
        try {
            Target::parse('example.com/health');
            $this->fail('Expected InvalidTargetException');
        } catch (InvalidTargetException $e) {
            $this->assertStringContainsString('https://example.com/health', $e->getMessage());
        }
    }

    public function test_rejects_out_of_range_port(): void
    {
        $this->expectException(InvalidTargetException::class);
        Target::parse('example.com:70000');
    }

    public function test_to_array_shape(): void
    {
        $data = Target::parse('https://example.com')->toArray();

        $this->assertSame(
            ['input', 'type', 'host', 'port', 'scheme', 'url'],
            array_keys($data)
        );
    }
}
