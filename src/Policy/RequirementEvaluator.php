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
namespace MuckiAdmin2FA\Policy;

use MuckiAdmin2FA\Core\Policy;
use MuckiAdmin2FA\Email\UsableMethods;
use MuckiAdmin2FA\Persistence\UserStateStorage;
use MuckiAdmin2FA\Service\Clock;
use MuckiAdmin2FA\Service\Settings;

/**
 * Decides whether a user needs a second factor at the current login.
 */
final readonly class RequirementEvaluator
{
    public function __construct(
        private Settings $settings,
        private Clock $clock,
        private UsableMethods $methods,
        private UserStateStorage $states,
    ) {
    }

    /**
     * Login decision. Starts the grace period of the user if it has not started yet, so it must only be
     * called from the login (after the password was verified).
     */
    public function evaluate(string $userId): Requirement
    {
        return $this->decide($userId, true);
    }

    /**
     * Same result as evaluate(), but never writes: a not yet started grace period counts as running.
     */
    public function peek(string $userId): Requirement
    {
        return $this->decide($userId, false);
    }

    private function decide(string $userId, bool $startGrace): Requirement
    {
        $policy = $this->settings->getPolicy();
        if ($policy === Policy::Off || $this->states->get($userId)->exempt) {
            return Requirement::NotRequired;
        }

        // Any configured method counts, even if its type is no longer in enabledMethods. R26: an undecryptable e-mail
        // method counts too (recovery code / reset), only an address change makes a method not count.
        if ($this->methods->configured($userId) !== []) {
            return Requirement::Challenge;
        }

        if ($policy === Policy::Optional) {
            return Requirement::GraceHint;
        }

        return $this->evaluateGrace($userId, $startGrace);
    }

    private function evaluateGrace(string $userId, bool $startGrace): Requirement
    {
        $now = $this->clock->now();
        $started = $startGrace
            ? $this->states->startGraceIfMissing($userId, $now)
            : $this->states->get($userId)->graceStartedAt;
        if ($started === null) {
            return Requirement::GraceHint;
        }
        $graceEnd = $started->modify('+' . $this->settings->getGracePeriodDays() . ' days');

        return $now < $graceEnd ? Requirement::GraceHint : Requirement::SetupRequired;
    }
}
