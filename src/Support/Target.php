<?php

namespace OneGbits\HostDoctor\Support;

use OneGbits\HostDoctor\Exceptions\InvalidTargetException;

/**
 * A parsed, normalized check target.
 *
 * Accepted inputs:
 *  - Full URL:      https://example.com/path, http://example.com:8080
 *  - Hostname:      example.com, example.com:8443
 *  - IPv4 address:  203.0.113.10, 203.0.113.10:22
 *  - IPv6 address:  2001:db8::10, [2001:db8::10]:22
 */
final class Target
{
    public const TYPE_URL = 'url';
    public const TYPE_HOST = 'host';
    public const TYPE_IP = 'ip';

    public string $input;
    public string $type;
    public string $host;
    public ?int $port;
    public ?string $scheme;
    public ?string $path;
    public ?string $query;
    public bool $hostIsIp;
    public ?int $ipVersion;

    private function __construct(
        string $input,
        string $type,
        string $host,
        ?int $port,
        ?string $scheme,
        ?string $path,
        ?string $query
    ) {
        $this->input = $input;
        $this->type = $type;
        $this->host = $host;
        $this->port = $port;
        $this->scheme = $scheme;
        $this->path = $path;
        $this->query = $query;

        $this->hostIsIp = filter_var($host, FILTER_VALIDATE_IP) !== false;
        $this->ipVersion = $this->hostIsIp
            ? (filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false ? 6 : 4)
            : null;
    }

    public static function parse(string $input): self
    {
        $raw = trim($input);

        if ($raw === '') {
            throw new InvalidTargetException('Target must not be empty.');
        }

        if (preg_match('#^[a-z][a-z0-9+.-]*://#i', $raw)) {
            return self::parseUrl($raw);
        }

        // Bare IP address (v4 or v6, no port).
        if (filter_var($raw, FILTER_VALIDATE_IP) !== false) {
            return new self($raw, self::TYPE_IP, strtolower($raw), null, null, null, null);
        }

        // Bracketed IPv6, optionally with port: [2001:db8::1]:22
        if (preg_match('#^\[([^\]]+)\](?::(\d{1,5}))?$#', $raw, $m)) {
            if (filter_var($m[1], FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === false) {
                throw new InvalidTargetException("Invalid IPv6 address: '{$m[1]}'.");
            }

            return new self($raw, self::TYPE_IP, strtolower($m[1]), self::validPort($m[2] ?? null), null, null, null);
        }

        // host:port or ipv4:port
        if (preg_match('#^([A-Za-z0-9._-]+):(\d{1,5})$#', $raw, $m)) {
            $host = strtolower(rtrim($m[1], '.'));
            $port = self::validPort($m[2]);
            $type = filter_var($host, FILTER_VALIDATE_IP) !== false ? self::TYPE_IP : self::TYPE_HOST;

            if ($type === self::TYPE_HOST) {
                self::assertHostname($host);
            }

            return new self($raw, $type, $host, $port, null, null, null);
        }

        // Bare hostname.
        $host = strtolower(rtrim($raw, '.'));
        self::assertHostname($host);

        return new self($raw, self::TYPE_HOST, $host, null, null, null, null);
    }

    private static function parseUrl(string $raw): self
    {
        $parts = parse_url($raw);

        if ($parts === false || empty($parts['host'])) {
            throw new InvalidTargetException("Could not parse URL: '{$raw}'.");
        }

        $scheme = strtolower($parts['scheme']);

        if (! in_array($scheme, ['http', 'https'], true)) {
            throw new InvalidTargetException("Unsupported URL scheme '{$scheme}'. Only http and https are supported.");
        }

        $host = strtolower(trim($parts['host'], '[]'));
        $port = isset($parts['port']) ? self::validPort((string) $parts['port']) : null;

        if (filter_var($host, FILTER_VALIDATE_IP) === false) {
            self::assertHostname($host);
        }

        return new self(
            $raw,
            self::TYPE_URL,
            $host,
            $port,
            $scheme,
            $parts['path'] ?? '/',
            $parts['query'] ?? null
        );
    }

    private static function assertHostname(string $host): void
    {
        $valid = (bool) preg_match(
            '/^[a-z0-9]([a-z0-9-]{0,62})?(\.[a-z0-9]([a-z0-9-]{0,62})?)*$/i',
            $host
        );

        if (! $valid || strlen($host) > 253) {
            $hint = str_contains($host, '/')
                ? " Did you mean 'https://{$host}'?"
                : '';

            throw new InvalidTargetException("Invalid target hostname: '{$host}'.{$hint}");
        }
    }

    private static function validPort(?string $port): ?int
    {
        if ($port === null || $port === '') {
            return null;
        }

        $value = (int) $port;

        if ($value < 1 || $value > 65535) {
            throw new InvalidTargetException("Port out of range: {$port}.");
        }

        return $value;
    }

    public function isUrl(): bool
    {
        return $this->type === self::TYPE_URL;
    }

    public function isIp(): bool
    {
        return $this->type === self::TYPE_IP;
    }

    /**
     * Effective TCP port: explicit port, or the scheme default for URLs.
     */
    public function effectivePort(): ?int
    {
        if ($this->port !== null) {
            return $this->port;
        }

        if ($this->scheme === 'https') {
            return 443;
        }

        if ($this->scheme === 'http') {
            return 80;
        }

        return null;
    }

    /**
     * Ports the full check probes by default.
     *
     * @return int[]
     */
    public function defaultPorts(): array
    {
        $explicit = $this->effectivePort();

        if ($this->port !== null) {
            return [$this->port];
        }

        if ($this->isUrl()) {
            return array_values(array_unique(array_merge([80, 443], $explicit !== null ? [$explicit] : [])));
        }

        return [80, 443];
    }

    /**
     * Canonical URL for URL targets, or a constructed one for host targets.
     */
    public function url(?bool $https = null): ?string
    {
        if ($this->isUrl()) {
            $scheme = $this->scheme;
            $default = $scheme === 'https' ? 443 : 80;
            $port = ($this->port !== null && $this->port !== $default) ? ':' . $this->port : '';

            return $scheme . '://' . $this->hostForUrl() . $port
                . ($this->path ?? '/')
                . ($this->query !== null ? '?' . $this->query : '');
        }

        if ($https === null) {
            return null;
        }

        return ($https ? 'https' : 'http') . '://' . $this->hostForUrl() . '/';
    }

    public function hostForUrl(): string
    {
        return str_contains($this->host, ':') ? '[' . $this->host . ']' : $this->host;
    }

    public function toArray(): array
    {
        return [
            'input' => $this->input,
            'type' => $this->type,
            'host' => $this->host,
            'port' => $this->port,
            'scheme' => $this->scheme,
            'url' => $this->isUrl() ? $this->url() : null,
        ];
    }
}
