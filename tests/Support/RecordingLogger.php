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
namespace MuckiAdmin2FA\tests\Support;

use Psr\Log\AbstractLogger;

/**
 * PSR-3 logger that records "level: message" lines.
 */
final class RecordingLogger extends AbstractLogger
{
    /** @var list<string> */
    public array $lines = [];

    public function log($level, string|\Stringable $message, array $context = []): void
    {
        $this->lines[] = $level . ': ' . $message;
    }

    public function has(string $needle): bool
    {
        foreach ($this->lines as $line) {
            if (str_contains($line, $needle)) {
                return true;
            }
        }

        return false;
    }
}
