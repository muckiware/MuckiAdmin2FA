<?php declare(strict_types=1);
/**
 * MuckiAdmin2FA
 *
 * @category   SW6 Plugin
 * @package    MuckiAdmin2FA
 * @copyright  Copyright (c) 2026 by Muckiware
 * @license    MIT
 * @author     Muckiware
 *
 */
namespace MuckiAdmin2FA\Audit;

use MuckiAdmin2FA\Core\Defaults;
use Psr\Log\LoggerInterface;

/**
 * Writes audit events in the MuckiLog convention: the context is exactly
 * Defaults::DEFAULT_LOGGER_CONFIG, all details are part of the message text.
 * Never pass secrets, codes or tokens as field values.
 */
final readonly class AuditLogger
{
    public function __construct(private LoggerInterface $logger)
    {
    }

    /**
     * @param array<string, string> $fields
     */
    public function log(AuditEvent $event, array $fields = []): void
    {
        try {
            $message = '[MuckiAdmin2FA] ' . $event->value;
            foreach ($fields as $key => $value) {
                $message .= ' ' . $key . '=' . $this->sanitise((string) $value);
            }

            $this->logger->{$event->level()}($message, Defaults::DEFAULT_LOGGER_CONFIG);
        } catch (\Throwable) {
            // Audit logging must never break the login flow.
        }
    }

    private function sanitise(string $value): string
    {
        $value = str_replace('\\', '\\\\', $value);
        $value = str_replace(["\r\n", "\n", "\r"], '\n', $value);
        if ($value !== '' && preg_match('/\s/', $value) !== 1) {
            return $value;
        }

        return '"' . str_replace('"', '\"', $value) . '"';
    }
}
