<?php

namespace OneGbits\HostDoctor\Console;

use Illuminate\Console\Command;
use OneGbits\HostDoctor\Exceptions\HostDoctorException;
use OneGbits\HostDoctor\HostDoctor;

class PortCommand extends Command
{
    protected $signature = 'hostdoctor:port
        {host : Hostname or IP address}
        {ports* : One or more TCP ports}
        {--json : Print the result as JSON}
        {--timeout= : Timeout in seconds}
        {--unsafe : Disable safe mode (allow private/internal targets)}';

    protected $description = 'Check TCP port connectivity of a host';

    public function handle(): int
    {
        /** @var HostDoctor $doctor */
        $doctor = $this->laravel->make('hostdoctor');

        if ($this->option('unsafe')) {
            $doctor = $doctor->withConfig(['safe_mode' => false]);
        }

        $options = [];

        if ($this->option('timeout') !== null) {
            $options['timeout'] = (float) $this->option('timeout');
        }

        $ports = array_map('intval', (array) $this->argument('ports'));

        try {
            $results = $doctor->ports((string) $this->argument('host'), $ports, $options);
        } catch (HostDoctorException $e) {
            $this->error($e->getMessage());

            return 3;
        }

        if ($this->option('json')) {
            $this->line(json_encode($results, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
        } else {
            $this->newLine();

            foreach ($results as $port => $entry) {
                $status = $entry['status'] ?? 'closed';
                $color = $status === 'open' ? 'green' : 'red';
                $latency = isset($entry['latency_ms']) ? "  {$entry['latency_ms']} ms" : '';
                $this->line(sprintf('   %-6s <fg=%s>%s</>%s', $port, $color, $status, $latency));
            }

            $this->newLine();
        }

        foreach ($results as $entry) {
            if (($entry['status'] ?? '') !== 'open') {
                return 2;
            }
        }

        return 0;
    }
}
