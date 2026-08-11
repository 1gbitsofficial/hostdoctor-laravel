<?php

namespace OneGbits\HostDoctor\Analysis;

/**
 * Reports which well-known security headers are present on a response.
 * This is observable-configuration reporting, not a vulnerability scan.
 */
final class SecurityHeaders
{
    /**
     * @param  array<string, string>  $responseHeaders  lowercase header name => value
     * @param  array<string, string>  $headerMap        short key => canonical header name
     */
    public static function analyze(array $responseHeaders, bool $https, array $headerMap): array
    {
        $analysis = [];

        foreach ($headerMap as $key => $headerName) {
            $lookup = strtolower($headerName);
            $present = array_key_exists($lookup, $responseHeaders);

            $entry = [
                'header' => $headerName,
                'present' => $present,
                'value' => $present ? $responseHeaders[$lookup] : null,
            ];

            if ($key === 'hsts' && ! $https) {
                $entry['applicable'] = false;
            }

            $analysis[$key] = $entry;
        }

        return ['https' => $https, 'headers' => $analysis];
    }
}
