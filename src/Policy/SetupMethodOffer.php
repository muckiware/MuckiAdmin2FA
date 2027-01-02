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

use MuckiAdmin2FA\Core\Defaults;
use MuckiAdmin2FA\Core\MethodType;
use MuckiAdmin2FA\Service\Settings;

/**
 * The single rule which method types a forced setup (setup challenge at login) offers: enabled and implemented ones,
 * e-mail only with allowEmailOnly (the user has no other method yet), never a passkey (set up only in the profile with a
 * user-verified session, spec §3.5). Never empty: without anything offerable TOTP is offered, so nobody is stuck
 * without a way to set up.
 */
final readonly class SetupMethodOffer
{
    public function __construct(private Settings $settings)
    {
    }

    /**
     * @return list<string>
     */
    public function offered(): array
    {
        $emailAllowed = $this->settings->isEmailOnlyAllowed();
        $offered = [];
        foreach ($this->settings->getEnabledMethods() as $method) {
            if ($method === MethodType::Passkey || !in_array($method->value, Defaults::IMPLEMENTED_METHODS, true)) {
                continue;
            }
            if ($method === MethodType::Email && !$emailAllowed) {
                continue;
            }
            $offered[] = $method->value;
        }

        return $offered === [] ? [MethodType::Totp->value] : $offered;
    }

    public function offers(MethodType $type): bool
    {
        return in_array($type->value, $this->offered(), true);
    }
}
