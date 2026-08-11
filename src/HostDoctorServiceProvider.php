<?php

namespace OneGbits\HostDoctor;

use Illuminate\Support\ServiceProvider;
use OneGbits\HostDoctor\Console\CheckCommand;
use OneGbits\HostDoctor\Console\PortCommand;
use OneGbits\HostDoctor\Console\TlsCommand;

class HostDoctorServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__ . '/../config/hostdoctor.php', 'hostdoctor');

        $this->app->singleton('hostdoctor', function ($app) {
            return new HostDoctor((array) $app['config']->get('hostdoctor', []));
        });

        $this->app->alias('hostdoctor', HostDoctor::class);
    }

    public function boot(): void
    {
        if ($this->app->runningInConsole()) {
            $this->publishes([
                __DIR__ . '/../config/hostdoctor.php' => $this->app->configPath('hostdoctor.php'),
            ], 'hostdoctor-config');

            $this->commands([
                CheckCommand::class,
                TlsCommand::class,
                PortCommand::class,
            ]);
        }
    }
}
