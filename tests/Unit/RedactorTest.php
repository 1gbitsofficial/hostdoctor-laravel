<?php

namespace OneGbits\HostDoctor\Tests\Unit;

use OneGbits\HostDoctor\Support\Redactor;
use PHPUnit\Framework\TestCase;

class RedactorTest extends TestCase
{
    public function test_redacts_sensitive_headers_case_insensitively(): void
    {
        $redacted = Redactor::headers([
            'Authorization' => 'Bearer secret-token',
            'COOKIE' => 'session=abc',
            'X-Api-Key' => 'key123',
            'Accept' => 'application/json',
        ]);

        $this->assertSame(Redactor::PLACEHOLDER, $redacted['Authorization']);
        $this->assertSame(Redactor::PLACEHOLDER, $redacted['COOKIE']);
        $this->assertSame(Redactor::PLACEHOLDER, $redacted['X-Api-Key']);
        $this->assertSame('application/json', $redacted['Accept']);
    }
}
