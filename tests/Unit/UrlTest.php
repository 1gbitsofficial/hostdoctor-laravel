<?php

namespace OneGbits\HostDoctor\Tests\Unit;

use OneGbits\HostDoctor\Support\Url;
use PHPUnit\Framework\TestCase;

class UrlTest extends TestCase
{
    public function test_resolves_absolute_location(): void
    {
        $this->assertSame(
            'https://other.example.com/x',
            Url::resolve('https://example.com/a', 'https://other.example.com/x')
        );
    }

    public function test_resolves_protocol_relative_location(): void
    {
        $this->assertSame(
            'https://cdn.example.com/x',
            Url::resolve('https://example.com/a', '//cdn.example.com/x')
        );
    }

    public function test_resolves_root_relative_location(): void
    {
        $this->assertSame(
            'https://example.com:8443/login',
            Url::resolve('https://example.com:8443/a/b', '/login')
        );
    }

    public function test_resolves_relative_path(): void
    {
        $this->assertSame(
            'https://example.com/a/x',
            Url::resolve('https://example.com/a/b', 'x')
        );
    }

    public function test_resolves_dot_dot_segments(): void
    {
        $this->assertSame(
            'https://example.com/x',
            Url::resolve('https://example.com/a/b/c', '../../x')
        );
    }

    public function test_resolves_query_only_location(): void
    {
        $this->assertSame(
            'https://example.com/a?page=2',
            Url::resolve('https://example.com/a', '?page=2')
        );
    }

    public function test_fragment_only_location_is_not_a_redirect(): void
    {
        $this->assertNull(Url::resolve('https://example.com/a', '#section'));
    }

    public function test_normalize_strips_default_port_and_lowercases(): void
    {
        $this->assertSame(
            'https://example.com/path',
            Url::normalize('HTTPS://Example.COM:443/path')
        );

        $this->assertSame(
            'http://example.com:8080/',
            Url::normalize('http://example.com:8080')
        );
    }

    public function test_host_and_port_helpers(): void
    {
        $this->assertSame('example.com', Url::host('https://Example.com/x'));
        $this->assertSame(443, Url::port('https://example.com/'));
        $this->assertSame(80, Url::port('http://example.com/'));
        $this->assertSame(8443, Url::port('https://example.com:8443/'));
        $this->assertTrue(Url::isHttps('https://example.com'));
        $this->assertFalse(Url::isHttps('http://example.com'));
    }
}
