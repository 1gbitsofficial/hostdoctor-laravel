<?php

namespace OneGbits\HostDoctor\Exceptions;

class BlockedTargetException extends HostDoctorException
{
    private string $host;

    public function __construct(string $host, string $message = '')
    {
        $this->host = $host;

        parent::__construct($message !== '' ? $message : sprintf(
            "Target '%s' is blocked by safe mode: it is, or resolves to, a private or reserved address. " .
            "Set hostdoctor.safe_mode to false to probe internal targets.",
            $host
        ));
    }

    public function host(): string
    {
        return $this->host;
    }
}
