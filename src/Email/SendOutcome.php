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
namespace MuckiAdmin2FA\Email;

/**
 * Result of a code send: status sent | throttled | failed, seconds until the next mail may be requested
 * (0 = now, or only a new login helps) and the masked address the code went to.
 */
final readonly class SendOutcome
{
    public const SENT = 'sent';
    public const THROTTLED = 'throttled';
    public const FAILED = 'failed';

    public function __construct(
        public string $status,
        public int $resendIn,
        public ?string $emailHint,
    ) {
    }
}
