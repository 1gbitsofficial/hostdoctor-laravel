<?php

namespace OneGbits\HostDoctor\Console;

use Illuminate\Console\Command;
use OneGbits\HostDoctor\Exceptions\HostDoctorException;
use OneGbits\HostDoctor\HostDoctor;

class TlsCommand extends Command
{
    protected $signature = 'hostdoctor:tls
        {host : Hostname or IP address}
        {--port=443 : TLS port}
        {--json : Print the result as JSON}
        {--timeout= : Timeout in seconds}
        {--unsafe : Disable safe mode (allow private/internal targets)}';

    protected $description = 'Inspect the TLS certificate of a host';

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

        try {
            $result = $doctor->tls((string) $this->argument('host'), (int) $this->option('port'), $options);
        } catch (HostDoctorException $e) {
            $this->error($e->getMessage());

            return 3;
        }

        if ($this->option('json')) {
            $this->line(json_encode($result, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
        } else {
            $this->render($result);
        }

        if (! ($result['enabled'] ?? false) || ! ($result['valid'] ?? false)) {
            return 2;
        }

        $days = $result['certificate']['days_remaining'] ?? null;
        $warnDays = (int) ($doctor->config()['tls']['expiry_warning_days'] ?? 14);

        return ($days !== null && $days < $warnDays) ? 1 : 0;
    }

    private function render(array $result): void
    {
        $this->newLine();
        $this->line(' TLS ' . $this->argument('host') . ':' . $this->option('port'));
        $this->newLine();

        if (! ($result['enabled'] ?? false)) {
            $this->line('   <fg=red>Handshake failed:</> ' . ($result['error'] ?? 'unreachable'));
            $this->newLine();

            return;
        }

        $cert = $result['certificate'] ?? [];

        $rows = [
            ['Protocol', $result['protocol'] ?? 'unknown'],
            ['Valid', ($result['valid'] ?? false) ? '<fg=green>yes</>' : '<fg=red>no (' . ($result['failure'] ?? 'unknown') . ')</>'],
            ['Hostname', ($result['hostname_match'] ?? false) ? 'match' : '<fg=red>mismatch</>'],
            ['Subject', $cert['subject'] ?? '-'],
            ['Issuer', $cert['issuer'] ?? '-'],
            ['Valid until', ($cert['valid_until'] ?? '-') . (isset($cert['days_remaining']) ? " ({$cert['days_remaining']} days)" : '')],
        ];

        foreach ($rows as [$label, $value]) {
            $this->line(sprintf('   %-12s %s', $label, $value));
        }

        $this->newLine();
    }
}
