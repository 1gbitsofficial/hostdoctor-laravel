<?php

namespace OneGbits\HostDoctor\Tests\Unit;

use OneGbits\HostDoctor\Analysis\SecurityHeaders;
use OneGbits\HostDoctor\HostDoctor;
use PHPUnit\Framework\TestCase;

class SecurityHeadersTest extends TestCase
{
    private function headerMap(): array
    {
        return HostDoctor::defaultConfig()['security_headers'];
    }

    public function test_reports_present_and_missing_headers(): void
    {
        $analysis = SecurityHeaders::analyze([
            'strict-transport-security' => 'max-age=63072000',
            'x-content-type-options' => 'nosniff',
        ], true, $this->headerMap());

        $headers = $analysis['headers'];

        $this->assertTrue($headers['hsts']['present']);
        $this->assertSame('max-age=63072000', $headers['hsts']['value']);
        $this->assertTrue($headers['x_content_type_options']['present']);
        $this->assertFalse($headers['csp']['present']);
        $this->assertNull($headers['csp']['value']);
        $this->assertSame('Content-Security-Policy', $headers['csp']['header']);
    }

    public function test_hsts_marked_not_applicable_on_plain_http(): void
    {
        $analysis = SecurityHeaders::analyze([], false, $this->headerMap());

        $this->assertFalse($analysis['https']);
        $this->assertFalse($analysis['headers']['hsts']['applicable']);
        $this->assertArrayNotHasKey('applicable', $analysis['headers']['csp']);
    }
}
