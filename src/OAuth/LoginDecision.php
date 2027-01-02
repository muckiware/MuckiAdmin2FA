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
use MuckiAdmin2FA\Email\SendOutcome;

/**
 * Outcome of the login gate: either issue tokens, or answer with a challenge. $emailHint is the masked address when
 * e-mail is among the methods; $email is the result of the automatic code send (only when one was attempted).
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
        public ?string $emailHint = null,
        public ?SendOutcome $email = null,
    ) {
    }

    public function withEmail(?string $emailHint, ?SendOutcome $email): self
    {
        return new self(
            $this->issueToken,
            $this->challenge,
            $this->setupRequired,
            $this->methods,
            $this->preferredMethod,
            $this->rememberDeviceDays,
            $emailHint,
            $email,
        );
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
