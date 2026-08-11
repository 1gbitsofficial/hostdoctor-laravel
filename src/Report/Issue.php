<?php

namespace OneGbits\HostDoctor\Report;

use Illuminate\Contracts\Support\Arrayable;
use JsonSerializable;

final class Issue implements Arrayable, JsonSerializable
{
    public string $code;
    public string $severity;
    public string $message;
    public ?string $check;
    public array $context;

    public function __construct(
        string $code,
        string $severity,
        string $message,
        ?string $check = null,
        array $context = []
    ) {
        $this->code = $code;
        $this->severity = $severity;
        $this->message = $message;
        $this->check = $check;
        $this->context = $context;
    }

    public function toArray(): array
    {
        $data = [
            'code' => $this->code,
            'severity' => $this->severity,
            'message' => $this->message,
            'check' => $this->check,
        ];

        if ($this->context !== []) {
            $data['context'] = $this->context;
        }

        return $data;
    }

    public function jsonSerialize(): array
    {
        return $this->toArray();
    }
}
