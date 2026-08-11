<?php

namespace OneGbits\HostDoctor\Tests;

use OneGbits\HostDoctor\Facades\HostDoctor as HostDoctorFacade;
use OneGbits\HostDoctor\HostDoctorServiceProvider;
use Orchestra\Testbench\TestCase as Orchestra;

abstract class TestCase extends Orchestra
{
    protected function getPackageProviders($app)
    {
        return [HostDoctorServiceProvider::class];
    }

    protected function getPackageAliases($app)
    {
        return ['HostDoctor' => HostDoctorFacade::class];
    }
}
