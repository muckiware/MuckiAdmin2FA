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
namespace MuckiAdmin2FA\tests\Service;

use PHPUnit\Framework\TestCase;
use Shopware\Core\System\SystemConfig\SystemConfigService;

use MuckiAdmin2FA\Core\MethodType;
use MuckiAdmin2FA\Core\Policy;
use MuckiAdmin2FA\Service\Settings;

class SettingsTest extends TestCase
{
    /**
     * @param array<string, mixed> $values
     */
    private function settings(array $values = []): Settings
    {
        $config = $this->createMock(SystemConfigService::class);
        $config->method('get')->willReturnCallback(
            static fn (string $key): mixed => $values[$key] ?? null
        );

        return new Settings($config);
    }

    public function testDefaultsWhenUnset(): void
    {
        $settings = $this->settings();

        static::assertSame(Policy::Optional, $settings->getPolicy());
        static::assertSame(7, $settings->getGracePeriodDays());
        static::assertSame(30, $settings->getRememberDeviceDays());
        static::assertSame([MethodType::Totp], $settings->getEnabledMethods());
    }

    public function testConfiguredValuesAreRead(): void
    {
        $settings = $this->settings([
            'MuckiAdmin2FA.config.policy' => 'required',
            'MuckiAdmin2FA.config.gracePeriodDays' => 3,
            'MuckiAdmin2FA.config.rememberDeviceDays' => 0,
            'MuckiAdmin2FA.config.enabledMethods' => ['totp'],
        ]);

        static::assertSame(Policy::Required, $settings->getPolicy());
        static::assertSame(3, $settings->getGracePeriodDays());
        static::assertSame(0, $settings->getRememberDeviceDays());
        static::assertSame([MethodType::Totp], $settings->getEnabledMethods());
    }

    public function testEnrolmentNotificationDefaultsToOnAndCanBeSwitchedOff(): void
    {
        static::assertTrue($this->settings()->isEnrolmentNotificationEnabled());
        static::assertFalse($this->settings(['MuckiAdmin2FA.config.notifyOnEnrolment' => false])->isEnrolmentNotificationEnabled());
        static::assertTrue($this->settings(['MuckiAdmin2FA.config.notifyOnEnrolment' => true])->isEnrolmentNotificationEnabled());
    }

    public function testShopNameIsTrimmedOrEmpty(): void
    {
        static::assertSame('', $this->settings()->getShopName());
        static::assertSame('Demo Shop', $this->settings(['core.basicInformation.shopName' => ' Demo Shop '])->getShopName());
    }

    public function testUnknownPolicyFallsBackToOptional(): void
    {
        $settings = $this->settings(['MuckiAdmin2FA.config.policy' => 'bogus']);

        static::assertSame(Policy::Optional, $settings->getPolicy());
    }

    public function testNegativeDaysAreClampedToZero(): void
    {
        $settings = $this->settings([
            'MuckiAdmin2FA.config.gracePeriodDays' => -5,
            'MuckiAdmin2FA.config.rememberDeviceDays' => '-1',
        ]);

        static::assertSame(0, $settings->getGracePeriodDays());
        static::assertSame(0, $settings->getRememberDeviceDays());
    }

    public function testEnabledMethodsIgnoresUnknownValues(): void
    {
        $settings = $this->settings([
            'MuckiAdmin2FA.config.enabledMethods' => ['sms', 'totp', 42, 'email', 'totp'],
        ]);

        static::assertSame([MethodType::Totp, MethodType::Email], $settings->getEnabledMethods());
    }

    public function testEnabledMethodsFallBackToTotpWhenNothingValid(): void
    {
        $settings = $this->settings(['MuckiAdmin2FA.config.enabledMethods' => ['sms']]);

        static::assertSame([MethodType::Totp], $settings->getEnabledMethods());
    }

    public function testEmailOnlyIsForbiddenByDefault(): void
    {
        static::assertFalse($this->settings()->isEmailOnlyAllowed());
        static::assertFalse($this->settings(['MuckiAdmin2FA.config.allowEmailOnly' => false])->isEmailOnlyAllowed());
        static::assertTrue($this->settings(['MuckiAdmin2FA.config.allowEmailOnly' => true])->isEmailOnlyAllowed());
    }

    public function testEnabledMethodsReadsTotpAndEmail(): void
    {
        $settings = $this->settings(['MuckiAdmin2FA.config.enabledMethods' => ['totp', 'email']]);

        static::assertSame([MethodType::Totp, MethodType::Email], $settings->getEnabledMethods());
    }

    public function testStoredTotpOnlyStaysTotpOnly(): void
    {
        $settings = $this->settings(['MuckiAdmin2FA.config.enabledMethods' => ['totp']]);

        static::assertSame([MethodType::Totp], $settings->getEnabledMethods(), 'old shops keep their choice');
    }
}
