<?php declare(strict_types=1);
/**
 * MuckiAdmin2FA
 *
 * @category   SW6 Plugin
 * @package    MuckiAdmin2FA
 * @copyright  Copyright (c) 2027 by Muckiware
 * @license    MIT
 * @author     Muckiware
 *
 */
namespace MuckiAdmin2FA\tests\Management;

use MuckiAdmin2FA\Core\MethodType;
use MuckiAdmin2FA\Management\EnrolmentGate;
use MuckiAdmin2FA\Management\ManagementException;
use MuckiAdmin2FA\tests\Support\ManagementTestBehaviour;
use PHPUnit\Framework\TestCase;

/**
 * Operator gate of profile setups, here for the passkey (first method allowed, only enabledMethods gates it).
 */
final class EnrolmentGateTest extends TestCase
{
    use ManagementTestBehaviour;

    protected function setUp(): void
    {
        $this->setUpManagement();
    }

    private function gate(): EnrolmentGate
    {
        return new EnrolmentGate($this->managementSettings(), $this->usableMethods());
    }

    public function testPasskeyAllowedAsFirstMethodWhenEnabled(): void
    {
        $this->enabled = [MethodType::Passkey];

        static::assertTrue($this->gate()->allows(self::USER, MethodType::Passkey));
    }

    public function testPasskeyAllowedNextToOtherMethodsAndEvenWithoutEmailOnly(): void
    {
        $this->enabled = [MethodType::Totp, MethodType::Email, MethodType::Passkey];
        $this->emailOnly = false;
        $this->addEmailMethod('e1');

        static::assertTrue($this->gate()->allows(self::USER, MethodType::Passkey));
    }

    public function testPasskeyRefusedWhenNotEnabled(): void
    {
        $this->enabled = [MethodType::Totp, MethodType::Email];

        static::assertFalse($this->gate()->allows(self::USER, MethodType::Passkey));
        try {
            $this->gate()->assertCanEnrol(self::USER, MethodType::Passkey);
            static::fail('expected METHOD_NOT_ALLOWED');
        } catch (ManagementException $e) {
            static::assertSame(403, $e->getStatusCode());
            static::assertSame(ManagementException::CODE_METHOD_NOT_ALLOWED, $e->getErrorCode());
        }
    }
}
