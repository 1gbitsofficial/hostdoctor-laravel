<?php

namespace OneGbits\HostDoctor\Contracts;

interface HttpProbe
{
    /**
     * Fetch a URL, following redirects manually.
     *
     * Options: timeout (float), max_redirects (int), max_body_bytes (int),
     * user_agent (string), headers (array<string,string>), method (GET|HEAD),
     * policy (\OneGbits\HostDoctor\Security\TargetPolicy|null).
     *
     * @return array{
     *     reachable: bool,
     *     status_code: int|null,
     *     response_time_ms: int|null,
     *     protocol: string|null,
     *     final_url: string|null,
     *     redirects: int,
     *     redirect_chain: array<int, array{url: string, status: int}>,
     *     redirect_loop: bool,
     *     redirects_exceeded: bool,
     *     blocked_redirect: string|null,
     *     headers: array<string, string>,
     *     timing: array|null,
     *     truncated: bool,
     *     error: string|null,
     *     error_code: string|null  // "timeout" | "refused" | "dns" | "tls" | "blocked" | "error"
     * }
     */
    public function fetch(string $url, array $options = []): array;
}
