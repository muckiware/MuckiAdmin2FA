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
namespace MuckiAdmin2FA\Management;

use MuckiAdmin2FA\Core\Defaults;
use MuckiAdmin2FA\Core\MethodType;
use MuckiAdmin2FA\Email\UsableMethods;
use MuckiAdmin2FA\Service\Settings;

/**
 * Operator gate for new setups in the profile: the type must be implemented and enabled (enabledMethods); e-mail
 * without allowEmailOnly only if the user already has a usable confirmed method of another type (recovery codes do
 * not count). Existing methods are never affected. The forced setup at login uses Policy/SetupMethodOffer instead;
 * for a user without a usable method both rules give the same answer.
 */
final readonly class EnrolmentGate
{
    public function __construct(
        private Settings $settings,
        private UsableMethods $usableMethods,
    ) {
    }

    public function allows(string $userId, MethodType $type): bool
    {
        if (!in_array($type->value, Defaults::IMPLEMENTED_METHODS, true)
            || !in_array($type, $this->settings->getEnabledMethods(), true)) {
            return false;
        }
        if ($type !== MethodType::Email || $this->settings->isEmailOnlyAllowed()) {
            return true;
        }

        return $this->hasUsableMethodOtherThan($userId, $type);
    }

    /**
     * @throws ManagementException 403 if the operator does not allow this setup
     */
    public function assertCanEnrol(string $userId, MethodType $type): void
    {
        if (!$this->allows($userId, $type)) {
            throw ManagementException::methodNotAllowed();
        }
    }

    private function hasUsableMethodOtherThan(string $userId, MethodType $type): bool
    {
        foreach ($this->usableMethods->list($userId) as $method) {
            if ($method->type !== $type->value) {
                return true;
            }
        }

        return false;
    }
}
