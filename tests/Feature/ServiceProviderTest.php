<?php

namespace OneGbits\HostDoctor\Tests\Feature;

use Illuminate\Support\Facades\Artisan;
use OneGbits\HostDoctor\Facades\HostDoctor as HostDoctorFacade;
use OneGbits\HostDoctor\HostDoctor;
use OneGbits\HostDoctor\Tests\TestCase;

class ServiceProviderTest extends TestCase
{
    public function test_container_binding_is_a_singleton(): void
    {
        $this->assertInstanceOf(HostDoctor::class, $this->app->make('hostdoctor'));
        $this->assertSame($this->app->make('hostdoctor'), $this->app->make('hostdoctor'));
        $this->assertSame($this->app->make('hostdoctor'), $this->app->make(HostDoctor::class));
    }

    public function test_config_defaults_are_merged(): void
    {
        $this->assertTrue(config('hostdoctor.safe_mode'));
        $this->assertSame(5.0, config('hostdoctor.timeout'));
        $this->assertSame(10, config('hostdoctor.http.max_redirects'));
        $this->assertSame(14, config('hostdoctor.tls.expiry_warning_days'));
        $this->assertSame(25, config('hostdoctor.scoring.deductions.DNS_RESOLUTION_FAILED'));
    }

    public function test_app_config_overrides_reach_the_instance(): void
    {
        config()->set('hostdoctor.timeout', 2.5);
        $this->app->forgetInstance('hostdoctor');

        /** @var HostDoctor $doctor */
        $doctor = $this->app->make('hostdoctor');

        $this->assertSame(2.5, $doctor->config()['timeout']);
    }

    public function test_facade_resolves(): void
    {
        $this->assertIsArray(HostDoctorFacade::config());
        $this->assertTrue(HostDoctorFacade::config()['safe_mode']);
    }

    public function test_commands_are_registered(): void
    {
        $commands = array_keys(Artisan::all());

        $this->assertContains('hostdoctor:check', $commands);
        $this->assertContains('hostdoctor:tls', $commands);
        $this->assertContains('hostdoctor:port', $commands);
    }
}
