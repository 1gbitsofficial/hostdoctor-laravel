<?php

namespace OneGbits\HostDoctor;

use OneGbits\HostDoctor\Analysis\Rules;
use OneGbits\HostDoctor\Analysis\Scorer;
use OneGbits\HostDoctor\Analysis\SecurityHeaders;
use OneGbits\HostDoctor\Contracts\HttpProbe;
use OneGbits\HostDoctor\Contracts\NetworkProbe;
use OneGbits\HostDoctor\Contracts\TcpProbe;
use OneGbits\HostDoctor\Contracts\TlsProbe;
use OneGbits\HostDoctor\Probes\CurlHttpProbe;
use OneGbits\HostDoctor\Probes\StreamTcpProbe;
use OneGbits\HostDoctor\Probes\StreamTlsProbe;
use OneGbits\HostDoctor\Probes\SystemNetworkProbe;
use OneGbits\HostDoctor\Report\Report;
use OneGbits\HostDoctor\Security\TargetPolicy;
use OneGbits\HostDoctor\Support\Redactor;
use OneGbits\HostDoctor\Support\Target;
use OneGbits\HostDoctor\Support\Url;

/**
 * HostDoctor — health checks for hosts, servers and web services.
 */
class HostDoctor
{
    public const VERSION = '1.0.0';

    /** @var array<string, mixed> */
    protected array $config;

    protected TargetPolicy $policy;
    protected NetworkProbe $networkProbe;
    protected TcpProbe $tcpProbe;
    protected TlsProbe $tlsProbe;
    protected HttpProbe $httpProbe;
    protected Rules $rules;
    protected Scorer $scorer;

    public function __construct(
        array $config = [],
        ?NetworkProbe $networkProbe = null,
        ?TcpProbe $tcpProbe = null,
        ?TlsProbe $tlsProbe = null,
        ?HttpProbe $httpProbe = null,
        ?TargetPolicy $policy = null,
        ?Rules $rules = null,
        ?Scorer $scorer = null
    ) {
        $this->config = array_replace_recursive(static::defaultConfig(), $config);
        $this->policy = $policy ?? new TargetPolicy((bool) $this->config['safe_mode']);
        $this->networkProbe = $networkProbe ?? new SystemNetworkProbe();
        $this->tcpProbe = $tcpProbe ?? new StreamTcpProbe();
        $this->tlsProbe = $tlsProbe ?? new StreamTlsProbe();
        $this->httpProbe = $httpProbe ?? new CurlHttpProbe();
        $this->rules = $rules ?? new Rules();
        $this->scorer = $scorer ?? new Scorer();
    }

    public static function defaultConfig(): array
    {
        return require __DIR__ . '/../config/hostdoctor.php';
    }

    public function config(): array
    {
        return $this->config;
    }

    /**
     * Clone this instance with configuration overrides, keeping the same
     * probes (and the policy, unless safe_mode changed).
     */
    public function withConfig(array $overrides): self
    {
        $clone = clone $this;
        $clone->config = array_replace_recursive($this->config, $overrides);

        if (array_key_exists('safe_mode', $overrides)
            && (bool) $overrides['safe_mode'] !== $this->policy->safeMode()
        ) {
            $clone->policy = new TargetPolicy((bool) $overrides['safe_mode']);
        }

        return $clone;
    }

    /**
     * Run the full check pipeline and return a normalized report.
     *
     * Options: ports (int[]), timeout (float), expected_status (int|int[]),
     * headers (array<string,string>), max_redirects (int), method (GET|HEAD).
     */
    public function check(string $target, array $options = []): Report
    {
        $startedAt = gmdate('Y-m-d\TH:i:s\Z');
        $start = microtime(true);

        $t = Target::parse($target);
        $this->policy->assertAllowed($t->host);

        $config = $this->configFor($options);
        $timeout = (float) $config['timeout'];
        $pinIp = $this->pinIp($t->host);

        $checks = [];

        // 1. Network (DNS / dual-stack)
        $checks['network'] = $this->networkProbe->resolve($t->host);

        // 2. TCP ports
        $ports = array_map('intval', (array) ($options['ports'] ?? $t->defaultPorts()));

        foreach ($ports as $port) {
            $checks['ports'][(string) $port] = $this->attempt(
                fn () => $this->tcpProbe->connect($t->host, $port, $timeout, ['connect_ip' => $pinIp]),
                fn (array $r) => ($r['status'] ?? '') === 'timeout',
                $config
            );
        }

        // 3. Web checks (URL and bare-host targets only)
        if ($t->isUrl() || (! $t->isIp() && $t->port === null)) {
            $https = $t->isUrl()
                ? $t->scheme === 'https'
                : (($checks['ports']['443']['status'] ?? '') === 'open');

            $runTls = $t->isUrl() ? $t->scheme === 'https' : $https;
            $tlsPort = $t->isUrl() ? ($t->effectivePort() ?? 443) : 443;

            if ($runTls) {
                $checks['tls'] = $this->attempt(
                    fn () => $this->tlsProbe->inspect($t->host, $tlsPort, $timeout, [
                        'connect_ip' => $pinIp,
                        'ca_file' => $config['tls']['ca_file'] ?? null,
                    ]),
                    fn (array $r) => ($r['failure'] ?? '') === 'timeout',
                    $config
                );
            }

            $url = $t->url($https);

            $checks['http'] = $this->attempt(
                fn () => $this->httpProbe->fetch($url, $this->httpOptions($config, $options)),
                fn (array $r) => ($r['error_code'] ?? '') === 'timeout',
                $config
            );

            $finalUrl = $checks['http']['final_url'] ?? $url;

            $checks['security'] = SecurityHeaders::analyze(
                $checks['http']['headers'] ?? [],
                Url::isHttps($finalUrl),
                $config['security_headers'] ?? []
            );
        }

        $issues = $this->rules->evaluate($t, $checks, $config);
        $score = $this->scorer->score($issues, $config);
        $status = $this->scorer->status($score, $issues, $config);

        return new Report(
            $t->toArray(),
            $status,
            $score,
            $startedAt,
            (int) round((microtime(true) - $start) * 1000),
            $checks,
            $issues,
            $this->metadata($options)
        );
    }

    /**
     * HTTP doctor: status, response time, protocol, redirect chain, headers.
     */
    public function http(string $url, array $options = []): array
    {
        $t = Target::parse($url);

        if (! $t->isUrl()) {
            $t = Target::parse('https://' . $url);
        }

        $this->policy->assertAllowed($t->host);

        $config = $this->configFor($options);

        return $this->attempt(
            fn () => $this->httpProbe->fetch($t->url(), $this->httpOptions($config, $options)),
            fn (array $r) => ($r['error_code'] ?? '') === 'timeout',
            $config
        );
    }

    /**
     * Redirect doctor: {count, loop, chain}.
     */
    public function redirects(string $url, array $options = []): array
    {
        $http = $this->http($url, $options);

        return [
            'count' => $http['redirects'],
            'loop' => $http['redirect_loop'],
            'chain' => $http['redirect_chain'],
        ];
    }

    /**
     * TLS doctor: certificate validity, expiration and protocol.
     */
    public function tls(string $host, int $port = 443, array $options = []): array
    {
        $t = Target::parse($host);
        $this->policy->assertAllowed($t->host);

        $config = $this->configFor($options);

        return $this->attempt(
            fn () => $this->tlsProbe->inspect($t->host, $port, (float) $config['timeout'], [
                'connect_ip' => $this->pinIp($t->host),
                'ca_file' => $config['tls']['ca_file'] ?? null,
            ]),
            fn (array $r) => ($r['failure'] ?? '') === 'timeout',
            $config
        );
    }

    /**
     * TCP doctor: single port connectivity.
     */
    public function port(string $host, int $port, array $options = []): array
    {
        $t = Target::parse($host);
        $this->policy->assertAllowed($t->host);

        $config = $this->configFor($options);

        return $this->attempt(
            fn () => $this->tcpProbe->connect($t->host, $port, (float) $config['timeout'], [
                'connect_ip' => $this->pinIp($t->host),
            ]),
            fn (array $r) => ($r['status'] ?? '') === 'timeout',
            $config
        );
    }

    /**
     * TCP doctor: multiple ports, keyed by port number.
     *
     * @param  int[]  $ports
     */
    public function ports(string $host, array $ports, array $options = []): array
    {
        $results = [];

        foreach ($ports as $port) {
            $results[(string) $port] = $this->port($host, (int) $port, $options);
        }

        return $results;
    }

    /**
     * Network doctor: IPv4/IPv6 resolution.
     */
    public function network(string $host): array
    {
        $t = Target::parse($host);

        return $this->networkProbe->resolve($t->host);
    }

    /**
     * Security-headers doctor.
     */
    public function security(string $url, array $options = []): array
    {
        $http = $this->http($url, $options);

        $analysis = SecurityHeaders::analyze(
            $http['headers'] ?? [],
            Url::isHttps($http['final_url'] ?? $url),
            $this->configFor($options)['security_headers'] ?? []
        );

        return ['reachable' => $http['reachable']] + $analysis;
    }

    protected function configFor(array $options): array
    {
        $config = $this->config;

        if (isset($options['timeout'])) {
            $config['timeout'] = (float) $options['timeout'];
        }

        if (isset($options['retries'])) {
            $config['retries'] = (int) $options['retries'];
        }

        if (array_key_exists('expected_status', $options)) {
            $config['http']['expected_status'] = $options['expected_status'];
        }

        if (isset($options['max_redirects'])) {
            $config['http']['max_redirects'] = (int) $options['max_redirects'];
        }

        return $config;
    }

    protected function httpOptions(array $config, array $options): array
    {
        return [
            'timeout' => (float) $config['timeout'],
            'max_redirects' => (int) $config['http']['max_redirects'],
            'max_body_bytes' => (int) $config['http']['max_body_bytes'],
            'user_agent' => (string) $config['user_agent'],
            'headers' => (array) ($options['headers'] ?? []),
            'method' => (string) ($options['method'] ?? 'GET'),
            'policy' => $this->policy,
        ];
    }

    protected function pinIp(string $host): ?string
    {
        if (! $this->policy->safeMode()) {
            return null;
        }

        if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
            return null;
        }

        return $this->policy->inspect($host)['ips'][0] ?? null;
    }

    /**
     * Run a probe, retrying on retryable (timeout) results.
     *
     * @template T
     * @param  callable(): T  $probe
     * @param  callable(T): bool  $shouldRetry
     * @return T
     */
    protected function attempt(callable $probe, callable $shouldRetry, array $config)
    {
        $retries = max(0, (int) ($config['retries'] ?? 0));
        $result = $probe();

        while ($retries-- > 0 && $shouldRetry($result)) {
            $result = $probe();
        }

        return $result;
    }

    protected function metadata(array $options): array
    {
        $metadata = [
            'generator' => '1gbits/hostdoctor-laravel',
            'generator_version' => self::VERSION,
            'safe_mode' => $this->policy->safeMode(),
        ];

        if (! empty($options['headers'])) {
            $metadata['request'] = [
                'headers' => Redactor::headers((array) $options['headers']),
            ];
        }

        return $metadata;
    }
}
