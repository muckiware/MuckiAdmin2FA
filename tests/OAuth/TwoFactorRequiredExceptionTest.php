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
namespace MuckiAdmin2FA\tests\OAuth;

use MuckiAdmin2FA\Challenge\IssuedChallenge;
use MuckiAdmin2FA\Email\SendOutcome;
use MuckiAdmin2FA\OAuth\LoginDecision;
use MuckiAdmin2FA\OAuth\TwoFactorRequiredException;
use PHPUnit\Framework\TestCase;

final class TwoFactorRequiredExceptionTest extends TestCase
{
    public function testLoginChallengePayload(): void
    {
        $challenge = new IssuedChallenge('tok', new \DateTimeImmutable('+300 seconds'));
        $e = TwoFactorRequiredException::fromDecision(LoginDecision::loginChallenge($challenge, ['totp'], 'totp', 30));

        static::assertSame(401, $e->getHttpStatusCode());
        static::assertSame('mucki_2fa_required', $e->getErrorType());
        $payload = $e->getPayload();
        unset($payload['message']); // league/oauth2-server 8 adds the deprecated "message" copy on read
        static::assertSame(
            ['error', 'error_description', 'challenge', 'expires_in', 'methods', 'preferred_method', 'setup_required', 'remember_device_days', 'email_hint'],
            array_keys($payload)
        );
        static::assertSame('mucki_2fa_required', $payload['error']);
        static::assertSame('tok', $payload['challenge']);
        static::assertSame(300, $payload['expires_in']);
        static::assertSame(['totp'], $payload['methods']);
        static::assertSame('totp', $payload['preferred_method']);
        static::assertFalse($payload['setup_required']);
        static::assertSame(30, $payload['remember_device_days']);
        static::assertNull($payload['email_hint']);
    }

    public function testEmailHintWithoutAutomaticSend(): void
    {
        $challenge = new IssuedChallenge('tok', new \DateTimeImmutable('+300 seconds'));
        $decision = LoginDecision::loginChallenge($challenge, ['totp', 'email'], null, 30)->withEmail('a***@b.de', null);

        $payload = TwoFactorRequiredException::fromDecision($decision)->getPayload();

        static::assertSame('a***@b.de', $payload['email_hint']);
        static::assertArrayNotHasKey('email_sent', $payload);
        static::assertArrayNotHasKey('email_resend_in', $payload);
        static::assertArrayNotHasKey('email_error', $payload);
    }

    /**
     * @return iterable<string, array{string, int, bool, ?string}>
     */
    public static function sendOutcomeProvider(): iterable
    {
        yield 'sent' => [SendOutcome::SENT, 60, true, null];
        yield 'throttled' => [SendOutcome::THROTTLED, 42, false, 'throttled'];
        yield 'failed' => [SendOutcome::FAILED, 60, false, 'send_failed'];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('sendOutcomeProvider')]
    public function testAutomaticSendFields(string $status, int $resendIn, bool $sent, ?string $error): void
    {
        $challenge = new IssuedChallenge('tok', new \DateTimeImmutable('+300 seconds'));
        $outcome = new SendOutcome($status, $resendIn, 'a***@b.de');
        $decision = LoginDecision::loginChallenge($challenge, ['email'], null, 30)->withEmail('a***@b.de', $outcome);

        $payload = TwoFactorRequiredException::fromDecision($decision)->getPayload();

        static::assertSame('a***@b.de', $payload['email_hint']);
        static::assertSame($sent, $payload['email_sent']);
        static::assertSame($resendIn, $payload['email_resend_in']);
        if ($error === null) {
            static::assertArrayNotHasKey('email_error', $payload);
        } else {
            static::assertSame($error, $payload['email_error']);
        }
    }

    public function testSetupPayload(): void
    {
        $challenge = new IssuedChallenge('tok', new \DateTimeImmutable('+300 seconds'));
        $payload = TwoFactorRequiredException::fromDecision(LoginDecision::setupChallenge($challenge, ['totp'], 0))->getPayload();

        static::assertTrue($payload['setup_required']);
        static::assertNull($payload['preferred_method']);
        static::assertSame(0, $payload['remember_device_days']);
    }

    public function testRejectsDecisionThatIssuesToken(): void
    {
        $this->expectException(\LogicException::class);
        TwoFactorRequiredException::fromDecision(LoginDecision::token());
    }
}
