<?php

namespace OneGbits\HostDoctor\Console;

use Illuminate\Console\Command;
use OneGbits\HostDoctor\Exceptions\HostDoctorException;
use OneGbits\HostDoctor\HostDoctor;
use OneGbits\HostDoctor\Report\Report;
use OneGbits\HostDoctor\Report\Severity;
use OneGbits\HostDoctor\Report\Status;

class CheckCommand extends Command
{
    protected $signature = 'hostdoctor:check
        {target : URL, hostname, IP or host:port to check}
        {--json : Print the full report as JSON}
        {--timeout= : Per-probe timeout in seconds}
        {--expect=* : Expected HTTP status code(s)}
        {--ports=* : Ports to probe (defaults to 80,443)}
        {--unsafe : Disable safe mode (allow private/internal targets)}';

    protected $description = 'Run a full HostDoctor health check against a target';

    public function handle(): int
    {
        $doctor = $this->doctor();

        $options = [];

        if ($this->option('timeout') !== null) {
            $options['timeout'] = (float) $this->option('timeout');
        }

        if ($this->option('expect') !== []) {
            $options['expected_status'] = array_map('intval', $this->option('expect'));
        }

        if ($this->option('ports') !== []) {
            $options['ports'] = array_map('intval', $this->option('ports'));
        }

        try {
            $report = $doctor->check((string) $this->argument('target'), $options);
        } catch (HostDoctorException $e) {
            $this->error($e->getMessage());

            return 3;
        }

        if ($this->option('json')) {
            $this->line($report->toJson(JSON_PRETTY_PRINT));

            return $report->exitCode();
        }

        $this->render($report);

        return $report->exitCode();
    }

    private function doctor(): HostDoctor
    {
        /** @var HostDoctor $doctor */
        $doctor = $this->laravel->make('hostdoctor');

        if ($this->option('unsafe')) {
            $doctor = $doctor->withConfig(['safe_mode' => false]);
        }

        return $doctor;
    }

    private function render(Report $report): void
    {
        $this->newLine();
        $this->line(' <options=bold>HostDoctor</> <fg=gray>v' . HostDoctor::VERSION . '</>');
        $this->line(' Target: <options=bold>' . ($report->target['input'] ?? '') . '</>');
        $this->newLine();

        foreach ($this->summaries($report) as [$label, $ok, $summary]) {
            $symbol = $ok === true ? '<fg=green>OK</>' : ($ok === false ? '<fg=red>!!</>' : '<fg=yellow>??</>');
            $this->line(sprintf('   %-10s %s  %s', $label, $symbol, $summary));
        }

        if ($report->issues !== []) {
            $this->newLine();
            $this->line(' Issues (' . count($report->issues) . '):');

            foreach ($report->issues as $issue) {
                $tag = [
                    Severity::CRITICAL => '<fg=red>critical</>',
                    Severity::WARNING => '<fg=yellow>warning </>',
                    Severity::INFO => '<fg=blue>info    </>',
                ][$issue->severity] ?? $issue->severity;

                $this->line("   {$tag} <options=bold>{$issue->code}</>  {$issue->message}");
            }
        }

        $statusColor = [
            Status::HEALTHY => 'green',
            Status::WARNING => 'yellow',
            Status::DEGRADED => 'yellow',
            Status::CRITICAL => 'red',
        ][$report->status] ?? 'default';

        $this->newLine();
        $this->line(' Score:  <options=bold>' . $report->score . '/100</>');
        $this->line(" Status: <fg={$statusColor};options=bold>" . strtoupper($report->status) . '</>');
        $this->newLine();
    }

    /**
     * @return array<int, array{0: string, 1: bool|null, 2: string}>
     */
    private function summaries(Report $report): array
    {
        $rows = [];

        if (($network = $report->check('network')) !== null) {
            $parts = [];
            $parts[] = ($network['ipv4_available'] ?? false)
                ? 'IPv4 ' . implode(', ', array_slice($network['ipv4'] ?? [], 0, 2))
                : 'no IPv4';
            $parts[] = ($network['ipv6_available'] ?? false) ? 'IPv6 available' : 'no IPv6';

            $rows[] = ['Network', (bool) ($network['reachable'] ?? false), implode(' · ', $parts)];
        }

        if (($ports = $report->check('ports')) !== null) {
            $parts = [];
            $allOpen = true;

            foreach ($ports as $port => $entry) {
                $status = $entry['status'] ?? 'closed';
                $allOpen = $allOpen && $status === 'open';
                $latency = isset($entry['latency_ms']) ? " ({$entry['latency_ms']} ms)" : '';
                $parts[] = "{$port} {$status}{$latency}";
            }

            $rows[] = ['Ports', $allOpen, implode(' · ', $parts)];
        }

        if (($tls = $report->check('tls')) !== null) {
            if ($tls['enabled'] ?? false) {
                $days = $tls['certificate']['days_remaining'] ?? null;
                $summary = ($tls['protocol'] ?? 'TLS')
                    . ' · ' . (($tls['valid'] ?? false) ? 'valid' : 'INVALID (' . ($tls['failure'] ?? 'unknown') . ')')
                    . ($days !== null ? " · expires in {$days} day(s)" : '');
                $rows[] = ['TLS', (bool) ($tls['valid'] ?? false), $summary];
            } else {
                $rows[] = ['TLS', false, 'handshake failed'];
            }
        }

        if (($http = $report->check('http')) !== null) {
            if ($http['reachable'] ?? false) {
                $summary = $http['status_code']
                    . ($http['protocol'] !== null ? ' · ' . $http['protocol'] : '')
                    . ' · ' . ($http['response_time_ms'] ?? '?') . ' ms'
                    . ' · ' . ($http['redirects'] ?? 0) . ' redirect(s)';
                $rows[] = ['HTTP', ($http['status_code'] ?? 500) < 400, $summary];
            } else {
                $rows[] = ['HTTP', false, $http['error'] ?? 'unreachable'];
            }
        }

        if (($security = $report->check('security')) !== null) {
            $missing = [];

            foreach ($security['headers'] ?? [] as $entry) {
                if (! ($entry['present'] ?? false) && ($entry['applicable'] ?? true)) {
                    $missing[] = $entry['header'];
                }
            }

            $rows[] = $missing === []
                ? ['Security', true, 'all observed headers present']
                : ['Security', null, 'missing: ' . implode(', ', $missing)];
        }

        return $rows;
    }
}
