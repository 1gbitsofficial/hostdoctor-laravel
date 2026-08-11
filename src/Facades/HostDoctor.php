<?php

namespace OneGbits\HostDoctor\Facades;

use Illuminate\Support\Facades\Facade;

/**
 * @method static \OneGbits\HostDoctor\Report\Report check(string $target, array $options = [])
 * @method static array http(string $url, array $options = [])
 * @method static array redirects(string $url, array $options = [])
 * @method static array tls(string $host, int $port = 443, array $options = [])
 * @method static array port(string $host, int $port, array $options = [])
 * @method static array ports(string $host, array $ports, array $options = [])
 * @method static array network(string $host)
 * @method static array security(string $url, array $options = [])
 * @method static \OneGbits\HostDoctor\HostDoctor withConfig(array $overrides)
 * @method static array config()
 *
 * @see \OneGbits\HostDoctor\HostDoctor
 */
class HostDoctor extends Facade
{
    protected static function getFacadeAccessor(): string
    {
        return 'hostdoctor';
    }
}
