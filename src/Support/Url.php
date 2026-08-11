<?php

namespace OneGbits\HostDoctor\Support;

/**
 * Small URL utilities used when following redirect chains.
 */
final class Url
{
    /**
     * Resolve a Location header value against the URL it was served from.
     * Returns null when the location is unusable as a redirect target.
     */
    public static function resolve(string $base, string $location): ?string
    {
        $location = trim($location);

        if ($location === '' || str_starts_with($location, '#')) {
            return null;
        }

        if (preg_match('#^[a-z][a-z0-9+.-]*://#i', $location)) {
            return $location;
        }

        $parts = parse_url($base);

        if ($parts === false || ! isset($parts['scheme'], $parts['host'])) {
            return null;
        }

        $origin = $parts['scheme'] . '://' . self::authority($parts);

        if (str_starts_with($location, '//')) {
            return $parts['scheme'] . ':' . $location;
        }

        if (str_starts_with($location, '/')) {
            return $origin . self::removeDotSegments($location);
        }

        $basePath = $parts['path'] ?? '/';

        if (str_starts_with($location, '?')) {
            return $origin . $basePath . $location;
        }

        $slash = strrpos($basePath, '/');
        $dir = $slash === false ? '/' : substr($basePath, 0, $slash + 1);

        return $origin . self::removeDotSegments($dir . $location);
    }

    /**
     * Canonical form used for redirect-loop detection.
     */
    public static function normalize(string $url): string
    {
        $parts = parse_url($url);

        if ($parts === false || ! isset($parts['scheme'], $parts['host'])) {
            return $url;
        }

        $scheme = strtolower($parts['scheme']);
        $host = strtolower($parts['host']);
        $default = $scheme === 'https' ? 443 : 80;
        $port = (isset($parts['port']) && $parts['port'] !== $default) ? ':' . $parts['port'] : '';
        $path = ($parts['path'] ?? '') === '' ? '/' : $parts['path'];
        $query = isset($parts['query']) ? '?' . $parts['query'] : '';

        return $scheme . '://' . $host . $port . $path . $query;
    }

    public static function host(string $url): ?string
    {
        $host = parse_url($url, PHP_URL_HOST);

        return is_string($host) ? strtolower(trim($host, '[]')) : null;
    }

    public static function port(string $url): int
    {
        $parts = parse_url($url);

        if (is_array($parts) && isset($parts['port'])) {
            return (int) $parts['port'];
        }

        return (is_array($parts) ? strtolower($parts['scheme'] ?? 'http') : 'http') === 'https' ? 443 : 80;
    }

    public static function isHttps(string $url): bool
    {
        return strtolower((string) parse_url($url, PHP_URL_SCHEME)) === 'https';
    }

    private static function authority(array $parts): string
    {
        return $parts['host'] . (isset($parts['port']) ? ':' . $parts['port'] : '');
    }

    private static function removeDotSegments(string $path): string
    {
        $stack = [];

        foreach (explode('/', $path) as $segment) {
            if ($segment === '' || $segment === '.') {
                continue;
            }

            if ($segment === '..') {
                array_pop($stack);
                continue;
            }

            $stack[] = $segment;
        }

        $result = '/' . implode('/', $stack);

        if ($result !== '/' && (str_ends_with($path, '/') || str_ends_with($path, '/.') || str_ends_with($path, '/..'))) {
            $result .= '/';
        }

        return $result;
    }
}
