<?php

namespace OneGbits\HostDoctor\Probes;

use OneGbits\HostDoctor\Contracts\NetworkProbe;

class SystemNetworkProbe implements NetworkProbe
{
    public function resolve(string $host): array
    {
        if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
            $isV6 = filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false;

            return [
                'reachable' => true,
                'ipv4' => $isV6 ? [] : [$host],
                'ipv6' => $isV6 ? [$host] : [],
                'ipv4_available' => ! $isV6,
                'ipv6_available' => $isV6,
            ];
        }

        $ipv4 = [];
        $ipv6 = [];

        foreach ((array) @dns_get_record($host, DNS_A) as $record) {
            if (isset($record['ip'])) {
                $ipv4[] = $record['ip'];
            }
        }

        foreach ((array) @dns_get_record($host, DNS_AAAA) as $record) {
            if (isset($record['ipv6'])) {
                $ipv6[] = $record['ipv6'];
            }
        }

        if ($ipv4 === [] && $ipv6 === []) {
            $fallback = gethostbyname($host);

            if ($fallback !== $host) {
                $ipv4[] = $fallback;
            }
        }

        return [
            'reachable' => $ipv4 !== [] || $ipv6 !== [],
            'ipv4' => array_values(array_unique($ipv4)),
            'ipv6' => array_values(array_unique($ipv6)),
            'ipv4_available' => $ipv4 !== [],
            'ipv6_available' => $ipv6 !== [],
        ];
    }
}
