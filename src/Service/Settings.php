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
namespace MuckiAdmin2FA\Service;

use Shopware\Core\System\SystemConfig\SystemConfigService;

use MuckiAdmin2FA\Core\MethodType;
use MuckiAdmin2FA\Core\Policy;

/**
 * Typed access to the plugin configuration. Not final so that tests can replace it with a mock.
 */
class Settings
{
    private const CONFIG_PREFIX = 'MuckiAdmin2FA.config.';
    private const DEFAULT_GRACE_PERIOD_DAYS = 7;
    private const DEFAULT_REMEMBER_DEVICE_DAYS = 30;

    public function __construct(private readonly SystemConfigService $systemConfigService)
    {
    }

    public function getPolicy(): Policy
    {
        $value = $this->systemConfigService->get(self::CONFIG_PREFIX . 'policy');

        return is_string($value) ? (Policy::tryFrom($value) ?? Policy::Optional) : Policy::Optional;
    }

    public function getGracePeriodDays(): int
    {
        return $this->getDays('gracePeriodDays', self::DEFAULT_GRACE_PERIOD_DAYS);
    }

    public function getRememberDeviceDays(): int
    {
        return $this->getDays('rememberDeviceDays', self::DEFAULT_REMEMBER_DEVICE_DAYS);
    }

    /**
     * @return list<MethodType>
     */
    public function getEnabledMethods(): array
    {
        $value = $this->systemConfigService->get(self::CONFIG_PREFIX . 'enabledMethods');
        if (!is_array($value)) {
            return [MethodType::Totp];
        }

        $methods = [];
        foreach ($value as $entry) {
            $method = is_string($entry) ? MethodType::tryFrom($entry) : null;
            if ($method !== null && !in_array($method, $methods, true)) {
                $methods[] = $method;
            }
        }

        return $methods === [] ? [MethodType::Totp] : $methods;
    }

    /**
     * E-mail as first/only method (also in the forced setup at login); default off. Switching it off keeps existing
     * e-mail methods valid.
     */
    public function isEmailOnlyAllowed(): bool
    {
        return (bool) $this->systemConfigService->get(self::CONFIG_PREFIX . 'allowEmailOnly');
    }

    /**
     * Mail to the user when a method gets confirmed; default on. The audit columns are written in any case.
     */
    public function isEnrolmentNotificationEnabled(): bool
    {
        $value = $this->systemConfigService->get(self::CONFIG_PREFIX . 'notifyOnEnrolment');

        return $value === null ? true : (bool) $value;
    }

    /**
     * Sender name of the notification mails (core.basicInformation.shopName), '' if not configured.
     */
    public function getShopName(): string
    {
        $value = $this->systemConfigService->get('core.basicInformation.shopName');

        return is_string($value) ? trim($value) : '';
    }

    private function getDays(string $key, int $default): int
    {
        $value = $this->systemConfigService->get(self::CONFIG_PREFIX . $key);
        if (!is_numeric($value)) {
            return $default;
        }

        return max(0, (int) $value);
    }
}
