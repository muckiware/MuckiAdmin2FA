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
namespace MuckiAdmin2FA\OAuth;

use MuckiAdmin2FA\Challenge\IssuedChallenge;

/**
 * Outcome of the login gate: either issue tokens, or answer with a challenge.
 */
final readonly class LoginDecision
{
    /**
     * @param list<string> $methods
     */
    public function __construct(
        public bool $issueToken,
        public ?IssuedChallenge $challenge,
        public bool $setupRequired,
        public array $methods,
        public ?string $preferredMethod,
        public int $rememberDeviceDays = 0,
    ) {
    }

    public static function token(): self
    {
        return new self(true, null, false, [], null);
    }

    /**
     * @param list<string> $methods the user's confirmed method types
     */
    public static function loginChallenge(
        IssuedChallenge $challenge,
        array $methods,
        ?string $preferredMethod,
        int $rememberDeviceDays,
    ): self {
        return new self(false, $challenge, false, $methods, $preferredMethod, $rememberDeviceDays);
    }

    /**
     * @param list<string> $methods the method types the user may set up
     */
    public static function setupChallenge(IssuedChallenge $challenge, array $methods, int $rememberDeviceDays): self
    {
        return new self(false, $challenge, true, $methods, null, $rememberDeviceDays);
    }
}
