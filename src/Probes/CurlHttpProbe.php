<?php

namespace OneGbits\HostDoctor\Probes;

use OneGbits\HostDoctor\Contracts\HttpProbe;
use OneGbits\HostDoctor\Security\TargetPolicy;
use OneGbits\HostDoctor\Support\Url;

class CurlHttpProbe implements HttpProbe
{
    private const REDIRECT_STATUSES = [301, 302, 303, 307, 308];

    public function fetch(string $url, array $options = []): array
    {
        $timeout = (float) ($options['timeout'] ?? 5.0);
        $maxRedirects = (int) ($options['max_redirects'] ?? 10);
        $maxBodyBytes = (int) ($options['max_body_bytes'] ?? 65536);
        $userAgent = (string) ($options['user_agent'] ?? 'HostDoctor/1.0');
        $requestHeaders = (array) ($options['headers'] ?? []);
        $method = strtoupper((string) ($options['method'] ?? 'GET'));

        /** @var TargetPolicy|null $policy */
        $policy = $options['policy'] ?? null;

        $result = [
            'reachable' => false,
            'status_code' => null,
            'response_time_ms' => null,
            'protocol' => null,
            'final_url' => null,
            'redirects' => 0,
            'redirect_chain' => [],
            'redirect_loop' => false,
            'redirects_exceeded' => false,
            'blocked_redirect' => null,
            'headers' => [],
            'timing' => null,
            'truncated' => false,
            'error' => null,
            'error_code' => null,
        ];

        $current = $url;
        $visited = [];

        for ($hop = 0; $hop <= $maxRedirects; $hop++) {
            $normalized = Url::normalize($current);

            if (isset($visited[$normalized])) {
                $result['redirect_loop'] = true;
                break;
            }

            $visited[$normalized] = true;

            $host = Url::host($current);

            if ($host === null) {
                $result['error'] = "Malformed URL in redirect chain: {$current}";
                $result['error_code'] = 'error';
                break;
            }

            $pinIp = null;

            if ($policy !== null && $policy->safeMode()) {
                $inspection = $policy->inspect($host);

                if (! $inspection['allowed']) {
                    if ($hop === 0) {
                        $result['error'] = "Target '{$host}' is blocked by safe mode.";
                        $result['error_code'] = 'blocked';
                    } else {
                        $result['blocked_redirect'] = $current;
                    }

                    break;
                }

                $pinIp = $inspection['ips'][0] ?? null;
            }

            $response = $this->request($current, $host, $pinIp, [
                'timeout' => $timeout,
                'max_body_bytes' => $maxBodyBytes,
                'user_agent' => $userAgent,
                'headers' => $requestHeaders,
                'method' => $method,
            ]);

            if ($response['error_code'] !== null) {
                $result['error'] = $response['error'];
                $result['error_code'] = $response['error_code'];
                break;
            }

            $status = $response['status'];
            $result['redirect_chain'][] = ['url' => $current, 'status' => $status];

            $location = $response['headers']['location'] ?? null;

            if (in_array($status, self::REDIRECT_STATUSES, true) && $location !== null) {
                $next = Url::resolve($current, $location);

                if ($next === null) {
                    $result['error'] = "Unusable Location header in redirect from {$current}";
                    $result['error_code'] = 'error';
                    break;
                }

                $result['redirects']++;
                $current = $next;
                continue;
            }

            // Final response.
            $result['reachable'] = true;
            $result['status_code'] = $status;
            $result['final_url'] = $current;
            $result['headers'] = $response['headers'];
            $result['protocol'] = $response['protocol'];
            $result['response_time_ms'] = $response['timing']['total_ms'] ?? null;
            $result['timing'] = $response['timing'];
            $result['truncated'] = $response['truncated'];

            return $result;
        }

        if (! $result['redirect_loop']
            && $result['blocked_redirect'] === null
            && $result['error'] === null
            && $result['redirects'] >= $maxRedirects
        ) {
            $result['redirects_exceeded'] = true;
        }

        return $result;
    }

    /**
     * Perform a single request without following redirects.
     *
     * @return array{
     *     status: int, headers: array<string, string>, protocol: string|null,
     *     timing: array|null, truncated: bool, error: string|null, error_code: string|null
     * }
     */
    protected function request(string $url, string $host, ?string $pinIp, array $options): array
    {
        $headers = [];
        $bodyBytes = 0;
        $truncated = false;
        $maxBodyBytes = $options['max_body_bytes'];

        $ch = curl_init($url);

        $curlOptions = [
            CURLOPT_RETURNTRANSFER => false,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_CONNECTTIMEOUT_MS => (int) ($options['timeout'] * 1000),
            CURLOPT_TIMEOUT_MS => (int) ($options['timeout'] * 1000),
            CURLOPT_USERAGENT => $options['user_agent'],
            // TLS validity is judged by the dedicated TLS probe; the HTTP
            // probe keeps reporting status/redirects even on a bad cert.
            CURLOPT_SSL_VERIFYPEER => false,
            CURLOPT_SSL_VERIFYHOST => 0,
            CURLOPT_ACCEPT_ENCODING => '',
            CURLOPT_NOSIGNAL => true,
            CURLOPT_HEADERFUNCTION => function ($ch, string $line) use (&$headers): int {
                $trimmed = trim($line);

                if (stripos($trimmed, 'HTTP/') === 0) {
                    // New response block (e.g. after a 100 Continue): reset.
                    $headers = [];
                } elseif (str_contains($trimmed, ':')) {
                    [$name, $value] = explode(':', $trimmed, 2);
                    $name = strtolower(trim($name));
                    $value = trim($value);
                    $headers[$name] = isset($headers[$name]) ? $headers[$name] . ', ' . $value : $value;
                }

                return strlen($line);
            },
            CURLOPT_WRITEFUNCTION => function ($ch, string $chunk) use (&$bodyBytes, &$truncated, $maxBodyBytes): int {
                $bodyBytes += strlen($chunk);

                if ($bodyBytes > $maxBodyBytes) {
                    $truncated = true;

                    return -1; // abort transfer — we have what we need
                }

                return strlen($chunk);
            },
        ];

        if ($options['method'] === 'HEAD') {
            $curlOptions[CURLOPT_NOBODY] = true;
        }

        if ($options['headers'] !== []) {
            $lines = [];

            foreach ($options['headers'] as $name => $value) {
                $lines[] = $name . ': ' . $value;
            }

            $curlOptions[CURLOPT_HTTPHEADER] = $lines;
        }

        if ($pinIp !== null && filter_var($host, FILTER_VALIDATE_IP) === false) {
            $curlOptions[CURLOPT_RESOLVE] = [$host . ':' . Url::port($url) . ':' . $pinIp];
        }

        curl_setopt_array($ch, $curlOptions);

        curl_exec($ch);

        $errno = curl_errno($ch);
        $error = curl_error($ch);
        $info = curl_getinfo($ch);
        unset($ch); // curl_close() is a no-op since PHP 8.0 and deprecated in 8.5

        $status = (int) ($info['http_code'] ?? 0);

        // A deliberately aborted body download is a success for our purposes.
        if (in_array($errno, [CURLE_WRITE_ERROR, CURLE_PARTIAL_FILE], true) && $truncated && $status > 0) {
            $errno = 0;
        }

        if ($errno !== 0 || $status === 0) {
            return [
                'status' => 0,
                'headers' => [],
                'protocol' => null,
                'timing' => null,
                'truncated' => $truncated,
                'error' => $error !== '' ? $error : "HTTP request failed (curl errno {$errno})",
                'error_code' => $this->mapCurlError($errno),
            ];
        }

        return [
            'status' => $status,
            'headers' => $headers,
            'protocol' => $this->protocolName((int) ($info['http_version'] ?? 0)),
            'timing' => $this->timing($info),
            'truncated' => $truncated,
            'error' => null,
            'error_code' => null,
        ];
    }

    private function timing(array $info): array
    {
        $ms = fn (string $key): int => (int) round((float) ($info[$key] ?? 0) * 1000);

        $dns = $ms('namelookup_time');
        $connect = $ms('connect_time');
        $tls = $ms('appconnect_time');
        $ttfb = $ms('starttransfer_time');

        return [
            'dns_ms' => $dns,
            'tcp_connect_ms' => max(0, $connect - $dns),
            'tls_handshake_ms' => $tls > 0 ? max(0, $tls - $connect) : 0,
            'ttfb_ms' => $ttfb,
            'total_ms' => $ms('total_time'),
        ];
    }

    private function protocolName(int $version): ?string
    {
        switch ($version) {
            case CURL_HTTP_VERSION_1_0:
                return 'HTTP/1.0';
            case CURL_HTTP_VERSION_1_1:
                return 'HTTP/1.1';
            case 3: // CURL_HTTP_VERSION_2_0
                return 'HTTP/2';
            case 30: // CURL_HTTP_VERSION_3
                return 'HTTP/3';
            default:
                return null;
        }
    }

    private function mapCurlError(int $errno): string
    {
        switch ($errno) {
            case CURLE_OPERATION_TIMEOUTED:
                return 'timeout';
            case CURLE_COULDNT_CONNECT:
                return 'refused';
            case CURLE_COULDNT_RESOLVE_HOST:
                return 'dns';
            case CURLE_SSL_CONNECT_ERROR:
            case CURLE_SSL_CERTPROBLEM:
            case CURLE_SSL_CIPHER:
            case 60: // CURLE_SSL_CACERT / peer verification
                return 'tls';
            default:
                return 'error';
        }
    }
}
