<?php

namespace OneGbits\HostDoctor\Support;

/**
 * Strips secrets from data that ends up in reports or logs.
 */
final class Redactor
{
    public const PLACEHOLDER = '[REDACTED]';

    private const SENSITIVE_HEADERS = [
        'authorization',
        'proxy-authorization',
        'cookie',
        'set-cookie',
        'x-api-key',
        'x-auth-token',
        'x-csrf-token',
        'api-key',
        'php-auth-pw',
    ];

    /**
     * @param  array<string, mixed>  $headers
     * @return array<string, mixed>
     */
    public static function headers(array $headers): array
    {
        $redacted = [];

        foreach ($headers as $name => $value) {
            $redacted[$name] = in_array(strtolower((string) $name), self::SENSITIVE_HEADERS, true)
                ? self::PLACEHOLDER
                : $value;
        }

        return $redacted;
    }
}
