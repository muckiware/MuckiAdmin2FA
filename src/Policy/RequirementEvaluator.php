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
use MuckiAdmin2FA\Persistence\MethodStorage;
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
        private MethodStorage $methods,
        private UserStateStorage $states,
    ) {
    }

    public function evaluate(string $userId): Requirement
    {
        $policy = $this->settings->getPolicy();
        if ($policy === Policy::Off || $this->states->get($userId)->exempt) {
            return Requirement::NotRequired;
        }

        // Any confirmed method counts, even if its type is no longer in enabledMethods.
        if ($this->methods->listConfirmed($userId) !== []) {
            return Requirement::Challenge;
        }

        if ($policy === Policy::Optional) {
            return Requirement::GraceHint;
        }

        return $this->evaluateGrace($userId);
    }

    private function evaluateGrace(string $userId): Requirement
    {
        $now = $this->clock->now();
        $started = $this->states->startGraceIfMissing($userId, $now);
        $graceEnd = $started->modify('+' . $this->settings->getGracePeriodDays() . ' days');

        return $now < $graceEnd ? Requirement::GraceHint : Requirement::SetupRequired;
    }
}
