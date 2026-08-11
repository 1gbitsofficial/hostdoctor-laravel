<?php

namespace OneGbits\HostDoctor\Tests\Support;

use OneGbits\HostDoctor\HostDoctor;
use OneGbits\HostDoctor\Report\Report;

class FakeHostDoctor extends HostDoctor
{
    private Report $report;

    public array $lastOptions = [];

    public ?string $lastTarget = null;

    public function __construct(Report $report)
    {
        parent::__construct();

        $this->report = $report;
    }

    public function check(string $target, array $options = []): Report
    {
        $this->lastTarget = $target;
        $this->lastOptions = $options;

        return $this->report;
    }

    public function withConfig(array $overrides): HostDoctor
    {
        return $this;
    }
}
