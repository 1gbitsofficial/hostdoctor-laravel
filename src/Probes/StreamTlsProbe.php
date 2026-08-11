<?php

namespace OneGbits\HostDoctor\Probes;

use OneGbits\HostDoctor\Contracts\TlsProbe;

class StreamTlsProbe implements TlsProbe
{
    public function inspect(string $host, int $port, float $timeout, array $options = []): array
    {
        $result = [
            'enabled' => false,
            'valid' => false,
            'hostname_match' => null,
            'protocol' => null,
            'certificate' => null,
            'failure' => null,
            'error' => null,
        ];

        // Strict pass: full verification against the system / configured CA bundle.
        $strict = $this->handshake($host, $port, $timeout, $options, true);

        if ($strict['ok']) {
            $result['enabled'] = true;
            $result['valid'] = true;
            $result['hostname_match'] = true;
            $result['protocol'] = $strict['protocol'];
            $result['certificate'] = $strict['certificate'];

            return $result;
        }

        // Lax pass: no verification, so we can still report certificate
        // details and say WHY the strict pass failed.
        $lax = $this->handshake($host, $port, $timeout, $options, false);

        if (! $lax['ok']) {
            $result['failure'] = $lax['timed_out'] ? 'timeout' : 'unreachable';
            $result['error'] = $lax['error'] ?? $strict['error'];

            return $result;
        }

        $result['enabled'] = true;
        $result['protocol'] = $lax['protocol'];
        $result['certificate'] = $lax['certificate'];
        $result['error'] = $strict['error'];

        $cert = $lax['certificate'];
        $result['hostname_match'] = $lax['hostname_match'];

        if ($cert !== null && isset($cert['days_remaining']) && $cert['days_remaining'] < 0) {
            $result['failure'] = 'expired';
        } elseif ($lax['hostname_match'] === false) {
            $result['failure'] = 'hostname_mismatch';
        } else {
            $result['failure'] = 'untrusted';
        }

        return $result;
    }

    /**
     * @return array{
     *     ok: bool, protocol: string|null, certificate: array|null,
     *     hostname_match: bool|null, error: string|null, timed_out: bool
     * }
     */
    private function handshake(string $host, int $port, float $timeout, array $options, bool $verify): array
    {
        $connectHost = $options['connect_ip'] ?? $host;

        $ssl = [
            'capture_peer_cert' => true,
            'verify_peer' => $verify,
            'verify_peer_name' => $verify,
            'allow_self_signed' => ! $verify,
            'peer_name' => $host, // SNI + name verification target
        ];

        if (! empty($options['ca_file'])) {
            $ssl['cafile'] = $options['ca_file'];
        }

        $context = stream_context_create(['ssl' => $ssl]);

        $errno = 0;
        $errstr = '';
        $address = 'ssl://' . $this->wrap($connectHost) . ':' . $port;

        $start = microtime(true);
        $stream = @stream_socket_client($address, $errno, $errstr, $timeout, STREAM_CLIENT_CONNECT, $context);
        $elapsed = microtime(true) - $start;

        if (! is_resource($stream)) {
            $error = $errstr !== '' ? $errstr : $this->lastOpensslError();

            return [
                'ok' => false,
                'protocol' => null,
                'certificate' => null,
                'hostname_match' => null,
                'error' => $error !== '' ? $error : "TLS connection failed (errno {$errno})",
                'timed_out' => $elapsed >= $timeout - 0.05,
            ];
        }

        $meta = stream_get_meta_data($stream);
        $protocol = $meta['crypto']['protocol'] ?? null;

        $params = stream_context_get_params($stream);
        $peerCert = $params['options']['ssl']['peer_certificate'] ?? null;

        fclose($stream);

        $certificate = $peerCert !== null ? $this->describeCertificate($peerCert) : null;
        $hostnameMatch = $verify
            ? true
            : ($certificate !== null ? $this->hostnameMatches($host, $certificate) : null);

        return [
            'ok' => true,
            'protocol' => $protocol,
            'certificate' => $certificate,
            'hostname_match' => $hostnameMatch,
            'error' => null,
            'timed_out' => false,
        ];
    }

    /**
     * @param  mixed  $cert  OpenSSLCertificate instance or resource
     */
    private function describeCertificate($cert): ?array
    {
        $parsed = @openssl_x509_parse($cert);

        if (! is_array($parsed)) {
            return null;
        }

        $validFrom = $parsed['validFrom_time_t'] ?? null;
        $validTo = $parsed['validTo_time_t'] ?? null;

        $san = [];

        foreach (explode(',', (string) ($parsed['extensions']['subjectAltName'] ?? '')) as $entry) {
            $entry = trim($entry);

            if (stripos($entry, 'DNS:') === 0) {
                $san[] = strtolower(substr($entry, 4));
            } elseif (stripos($entry, 'IP Address:') === 0) {
                $san[] = strtolower(trim(substr($entry, 11)));
            }
        }

        return [
            'subject' => $parsed['subject']['CN'] ?? null,
            'issuer' => $parsed['issuer']['O'] ?? $parsed['issuer']['CN'] ?? null,
            'valid_from' => $validFrom !== null ? gmdate('Y-m-d\TH:i:s\Z', $validFrom) : null,
            'valid_until' => $validTo !== null ? gmdate('Y-m-d\TH:i:s\Z', $validTo) : null,
            'days_remaining' => $validTo !== null ? (int) floor(($validTo - time()) / 86400) : null,
            'san' => $san,
        ];
    }

    private function hostnameMatches(string $host, array $certificate): bool
    {
        $host = strtolower(rtrim($host, '.'));

        $names = $certificate['san'] ?? [];

        if ($names === [] && ! empty($certificate['subject'])) {
            $names = [strtolower($certificate['subject'])];
        }

        foreach ($names as $name) {
            if ($this->matchesName($host, $name)) {
                return true;
            }
        }

        return false;
    }

    private function matchesName(string $host, string $pattern): bool
    {
        $pattern = strtolower(rtrim($pattern, '.'));

        if ($pattern === $host) {
            return true;
        }

        // Wildcard matches exactly one leftmost label: *.example.com
        if (str_starts_with($pattern, '*.')) {
            $suffix = substr($pattern, 1); // ".example.com"
            $dot = strpos($host, '.');

            return $dot !== false && substr($host, $dot) === $suffix;
        }

        return false;
    }

    private function lastOpensslError(): string
    {
        $message = '';

        while (($line = openssl_error_string()) !== false) {
            $message = $line;
        }

        return $message;
    }

    private function wrap(string $host): string
    {
        return str_contains($host, ':') ? '[' . $host . ']' : $host;
    }
}
