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
namespace MuckiAdmin2FA\tests\Management;

use MuckiAdmin2FA\Challenge\Challenge;
use MuckiAdmin2FA\Core\Defaults;
use MuckiAdmin2FA\Core\MethodType;
use MuckiAdmin2FA\Core\Policy;
use MuckiAdmin2FA\Enrolment\EnrolmentContext;
use MuckiAdmin2FA\Management\ManagementException;
use MuckiAdmin2FA\Management\UserInfo;
use MuckiAdmin2FA\Persistence\MethodRecord;
use MuckiAdmin2FA\Persistence\TrustedDeviceRecord;
use MuckiAdmin2FA\Persistence\UserState;
use MuckiAdmin2FA\Recovery\RecoveryCodeService;
use MuckiAdmin2FA\tests\Support\ManagementTestBehaviour;
use OTPHP\TOTP;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class TwoFactorManagerTest extends TestCase
{
    use ManagementTestBehaviour;

    private const SECRET = 'JBSWY3DPEHPK3PXP';

    protected function setUp(): void
    {
        $this->setUpManagement();
    }

    private static function profile(): EnrolmentContext
    {
        return new EnrolmentContext(EnrolmentContext::VIA_PROFILE, '192.0.2.10', 'UnitBrowser');
    }

    private function addMethod(string $id, bool $confirmed = true, ?\DateTimeImmutable $createdAt = null, string $user = self::USER): void
    {
        $created = $createdAt ?? $this->clock->now();
        $this->methods->insert(new MethodRecord(
            $id,
            $user,
            'totp',
            null,
            $this->encryptor->encrypt(self::SECRET),
            $confirmed ? $created : null,
            null,
            null,
            $created
        ));
    }

    private function code(): string
    {
        return TOTP::createFromSecret(self::SECRET)->at($this->clock->now()->getTimestamp());
    }

    private function addDevice(string $id): void
    {
        $this->devices->insert(new TrustedDeviceRecord($id, self::USER, 'h' . $id, 'Firefox', $this->clock->now()->modify('+5 days'), null, $this->clock->now()));
    }

    public function testConfirmFirstMethodReturnsRecoveryCodes(): void
    {
        $this->addMethod('aa', false);

        $codes = $this->manager->confirmTotpSetup(self::USER, 'aa', $this->code(), self::profile());

        static::assertIsArray($codes);
        static::assertCount(Defaults::RECOVERY_CODE_COUNT, $codes);
        static::assertNotNull($this->methods->rows['aa']->confirmedAt);
        static::assertTrue($this->logger->has('method_added'));
        static::assertFalse($this->logger->has(self::SECRET));
        static::assertFalse($this->logger->has($this->code()));
    }

    public function testConfirmStoresTheEnrolmentAuditAndNotifiesAfterwards(): void
    {
        $this->addMethod('aa', false);

        $this->manager->confirmTotpSetup(self::USER, 'aa', $this->code(), self::profile());

        $row = $this->methods->rows['aa'];
        static::assertSame('profile', $row->confirmedVia);
        static::assertSame('192.0.2.10', $row->confirmedIp);
        static::assertSame('UnitBrowser', $row->confirmedUserAgent);
        static::assertSame([[self::USER, 'aa']], $this->notifications->calls);
    }

    public function testLostConfirmRaceIs404WithoutSideEffects(): void
    {
        $this->addMethod('aa', false);
        $this->methods->loseNextConfirm = true;

        try {
            $this->manager->confirmTotpSetup(self::USER, 'aa', $this->code(), self::profile());
            static::fail('expected 404');
        } catch (ManagementException $e) {
            static::assertSame(404, $e->getStatusCode());
        }

        static::assertSame('parallel', $this->methods->rows['aa']->confirmedVia);
        static::assertFalse($this->logger->has('method_added'));
        static::assertSame([], $this->codes->rows, 'no recovery codes regenerated');
        static::assertSame([], $this->notifications->calls);
    }

    public function testWrongCodeDoesNotNotify(): void
    {
        $this->addMethod('aa', false);

        $this->manager->confirmTotpSetup(self::USER, 'aa', '000000', self::profile());

        static::assertSame([], $this->notifications->calls);
    }

    public function testStatusShowsEnrolmentAuditPerMethod(): void
    {
        $this->addMethod('aa', false);
        $this->manager->confirmTotpSetup(self::USER, 'aa', $this->code(), self::profile());

        $method = $this->report->status(self::USER)['methods'][0];

        static::assertSame($this->clock->now()->format(\DATE_ATOM), $method['confirmedAt']);
        static::assertSame('profile', $method['confirmedVia']);
        static::assertSame('192.0.2.10', $method['confirmedIp']);
        static::assertArrayNotHasKey('confirmedUserAgent', $method);
    }

    public function testUsersStatusContainsLastEnrolmentOnlyOnRequest(): void
    {
        $this->addMethod('aa', false);
        $this->manager->confirmTotpSetup(self::USER, 'aa', $this->code(), self::profile());
        $this->clock->current = $this->clock->current->modify('+60 seconds');
        $this->addMethod('bb', false);
        $this->manager->confirmTotpSetup(self::USER, 'bb', $this->code(), new EnrolmentContext(EnrolmentContext::VIA_LOGIN_SETUP, '198.51.100.1', null));

        $plain = $this->report->usersStatus([self::USER, self::ADMIN]);
        $full = $this->report->usersStatus([self::USER, self::ADMIN], true);

        static::assertSame(['configured', 'exempt', 'inGrace', 'types'], array_keys($plain[self::USER]));
        static::assertSame(
            ['at' => $this->clock->now()->format(\DATE_ATOM), 'via' => 'login_setup', 'ip' => '198.51.100.1'],
            $full[self::USER]['lastEnrolment']
        );
        static::assertNull($full[self::ADMIN]['lastEnrolment']);
    }

    /**
     * The only confirmed method is an e-mail method made unusable by an address change: TOTP is the first usable one.
     */
    public function testConfirmAfterOnlyAnUnusableMethodReturnsFreshRecoveryCodes(): void
    {
        $this->addEmailMethod('old', 'old@example.test');
        $old = (new RecoveryCodeService($this->codes))->regenerate(self::USER);
        $this->addMethod('aa', false);

        $codes = $this->manager->confirmTotpSetup(self::USER, 'aa', $this->code(), self::profile());

        static::assertIsArray($codes);
        static::assertCount(Defaults::RECOVERY_CODE_COUNT, $codes);
        static::assertSame([], array_intersect($old, $codes));
    }

    public function testConfirmSecondMethodReturnsEmpty(): void
    {
        $this->addMethod('aa');
        $this->addMethod('bb', false);

        static::assertSame([], $this->manager->confirmTotpSetup(self::USER, 'bb', $this->code(), self::profile()));
        static::assertSame([], $this->codes->rows, 'existing recovery codes stay untouched');
    }

    public function testWrongCodeReturnsNull(): void
    {
        $this->addMethod('aa', false);

        static::assertNull($this->manager->confirmTotpSetup(self::USER, 'aa', '000000', self::profile()));
        static::assertNull($this->methods->rows['aa']->confirmedAt);
        static::assertSame([], $this->codes->rows);
    }

    public function testConfirmUnknownOrForeignOrConfirmedMethodIsNotFound(): void
    {
        $this->addMethod('aa', false, null, self::ADMIN);
        $this->addMethod('bb');

        foreach (['aa', 'bb', 'zz'] as $id) {
            try {
                $this->manager->confirmTotpSetup(self::USER, $id, $this->code(), self::profile());
                static::fail('expected 404 for ' . $id);
            } catch (ManagementException $e) {
                static::assertSame(404, $e->getStatusCode());
            }
        }
    }

    public function testRemoveLastMethodClearsCodesAndDevices(): void
    {
        $this->addMethod('aa');
        (new RecoveryCodeService($this->codes))->regenerate(self::USER);
        $this->addDevice('d1');

        $this->manager->removeMethod(self::USER, 'aa');

        static::assertSame([], $this->methods->rows);
        static::assertSame([], $this->codes->rows);
        static::assertSame([], $this->devices->rows);
        static::assertTrue($this->logger->has('method_removed'));
    }

    public function testRemoveOneOfTwoKeepsCodesAndDevices(): void
    {
        $this->addMethod('aa');
        $this->addMethod('bb');
        (new RecoveryCodeService($this->codes))->regenerate(self::USER);
        $this->addDevice('d1');

        $this->manager->removeMethod(self::USER, 'aa');

        static::assertCount(1, $this->methods->rows);
        static::assertCount(10, $this->codes->rows);
        static::assertCount(1, $this->devices->rows);
    }

    /**
     * M2: an e-mail method whose address changed does not count as configured, so removing the last usable method
     * wipes recovery codes and devices like removing the last method.
     */
    public function testRemoveLastUsableMethodBesideAnAddressChangedEmailClearsCodesAndDevices(): void
    {
        $this->addMethod('aa');
        $this->addEmailMethod('em', 'old@example.test');
        (new RecoveryCodeService($this->codes))->regenerate(self::USER);
        $this->addDevice('d1');

        $this->manager->removeMethod(self::USER, 'aa');

        static::assertSame([], $this->codes->rows);
        static::assertSame([], $this->devices->rows);
    }

    /**
     * M2/R26: an undecryptable e-mail method still counts as configured (the login keeps the challenge), so the
     * recovery codes stay: they are the way back in.
     */
    public function testRemoveTotpBesideAnUndecryptableEmailKeepsCodesAndDevices(): void
    {
        $this->addMethod('aa');
        $this->addUndecryptableEmailMethod('em');
        (new RecoveryCodeService($this->codes))->regenerate(self::USER);
        $this->addDevice('d1');

        $this->manager->removeMethod(self::USER, 'aa');

        static::assertCount(10, $this->codes->rows);
        static::assertCount(1, $this->devices->rows);
    }

    public function testRegenerateCountsConfiguredMethodsOnly(): void
    {
        $this->addEmailMethod('em', 'old@example.test');
        try {
            $this->manager->regenerateRecoveryCodes(self::USER);
            static::fail('an address-changed e-mail method alone is no configured method');
        } catch (ManagementException $e) {
            static::assertSame(409, $e->getStatusCode());
        }

        $this->addUndecryptableEmailMethod('eu');
        static::assertCount(10, $this->manager->regenerateRecoveryCodes(self::USER));
    }

    private function addUndecryptableEmailMethod(string $id): void
    {
        $now = $this->clock->now();
        $this->methods->insert(new MethodRecord($id, self::USER, 'email', null, 'v1:garbage', $now, null, null, $now));
    }

    public function testRemoveForeignMethodIsNotFound(): void
    {
        $this->addMethod('aa', true, null, self::ADMIN);

        try {
            $this->manager->removeMethod(self::USER, 'aa');
            static::fail('expected 404');
        } catch (ManagementException $e) {
            static::assertSame(404, $e->getStatusCode());
            static::assertSame(ManagementException::CODE_NOT_FOUND, $e->getErrorCode());
        }
        static::assertArrayHasKey('aa', $this->methods->rows, 'the foreign method must survive');
        static::assertFalse($this->logger->has('method_removed'));
    }

    public function testRegenerateRequiresMethod(): void
    {
        try {
            $this->manager->regenerateRecoveryCodes(self::USER);
            static::fail('expected conflict');
        } catch (ManagementException $e) {
            static::assertSame(409, $e->getStatusCode());
        }

        $this->addMethod('aa');
        static::assertCount(10, $this->manager->regenerateRecoveryCodes(self::USER));
        static::assertTrue($this->logger->has('recovery_codes_regenerated'));
    }

    public function testResetKeepsGraceStart(): void
    {
        $grace = new \DateTimeImmutable('2026-06-01 00:00:00', new \DateTimeZone('UTC'));
        $this->states->save(new UserState(self::USER, $grace, 'totp', false, null, null, 0, null, null));
        $this->addMethod('aa');
        $this->addMethod('pending', false);
        (new RecoveryCodeService($this->codes))->regenerate(self::USER);
        $this->addDevice('d1');
        $this->challenges->issue(self::USER, 'administration', ['write'], 'login');

        $this->manager->reset(self::USER, self::ADMIN);

        static::assertSame([], $this->methods->rows);
        static::assertSame([], $this->codes->rows);
        static::assertSame([], $this->devices->rows);
        static::assertSame([], $this->challengeRows->rows);
        static::assertEquals($grace, $this->states->get(self::USER)->graceStartedAt);
    }

    public function testResetLiftsLockout(): void
    {
        $grace = new \DateTimeImmutable('2026-06-01 00:00:00', new \DateTimeZone('UTC'));
        $locked = $this->clock->now()->modify('+10 minutes');
        $this->states->save(new UserState(self::USER, $grace, null, false, null, null, 10, $this->clock->now(), $locked));

        $this->manager->reset(self::USER, 'cli');

        $state = $this->states->get(self::USER);
        static::assertSame(0, $state->failedAttempts);
        static::assertNull($state->lockedUntil);
        static::assertNull($state->failedWindowStartedAt);
        static::assertEquals($grace, $state->graceStartedAt);
        static::assertTrue($this->logger->has('actor=cli'));
    }

    public function testResetKeepsConsumedChallengesAndOtherUsers(): void
    {
        $this->addMethod('other', true, null, self::ADMIN);
        $issued = $this->challenges->issue(self::USER, 'administration', ['write'], 'login');
        $this->challenges->consume($this->challenges->resolve($issued->token, 'administration'));
        $this->challenges->issue(self::ADMIN, 'administration', ['write'], 'login');

        $this->manager->reset(self::USER, self::ADMIN);

        static::assertCount(2, $this->challengeRows->rows);
        static::assertArrayHasKey('other', $this->methods->rows);
    }

    public function testResetLogsActor(): void
    {
        $this->manager->reset(self::USER, 'cli');
        static::assertTrue($this->logger->has('warning: [MuckiAdmin2FA] reset user=' . self::USER . ' actor=cli'));

        $this->manager->reset(self::USER, self::ADMIN);
        static::assertTrue($this->logger->has('actor=' . self::ADMIN));
    }

    public function testSetExemptLogs(): void
    {
        $this->manager->setExempt(self::USER, true, self::ADMIN);

        $state = $this->states->get(self::USER);
        static::assertTrue($state->exempt);
        static::assertSame(self::ADMIN, $state->exemptBy);
        static::assertTrue($this->logger->has('warning: [MuckiAdmin2FA] exempt_changed user=' . self::USER . ' by=' . self::ADMIN . ' exempt=1'));

        $this->manager->setExempt(self::USER, false, self::ADMIN);
        static::assertFalse($this->states->get(self::USER)->exempt);
        static::assertTrue($this->logger->has('exempt=0'));
    }

    public function testStartTotpSetupCreatesPendingMethodAndRemovesOldPendingOnes(): void
    {
        $old = $this->clock->now()->modify('-2 days');
        $this->addMethod('oldpending', false, $old);
        $this->addMethod('oldpending-other', false, $old, self::ADMIN);
        $this->addMethod('oldconfirmed', true, $old);
        $this->addMethod('freshpending', false);

        $setup = $this->manager->startTotpSetup(self::USER, 'jane');

        static::assertArrayNotHasKey('oldpending', $this->methods->rows);
        static::assertArrayHasKey('oldpending-other', $this->methods->rows, 'only the own user is cleaned');
        static::assertArrayHasKey('oldconfirmed', $this->methods->rows);
        static::assertArrayHasKey('freshpending', $this->methods->rows);
        static::assertMatchesRegularExpression('/^[0-9a-f]{32}$/', $setup['methodId']);
        static::assertStringStartsWith('otpauth://totp/', $setup['uri']);
        static::assertStringContainsString($setup['secret'], $setup['uri']);
        static::assertStringContainsString('<svg', $setup['svg']);
        $row = $this->methods->rows[$setup['methodId']];
        static::assertNull($row->confirmedAt);
        static::assertNotSame($setup['secret'], $row->secret, 'the secret is stored encrypted');
        static::assertSame($setup['secret'], $this->encryptor->decrypt($row->secret));
        static::assertFalse($this->logger->has($setup['secret']));
    }

    /**
     * @return iterable<string, array{0: ?string, 1: ?string}>
     */
    public static function methodNameProvider(): iterable
    {
        yield 'no name' => [null, null];
        yield 'empty' => ['', null];
        yield 'only spaces' => ["  \t ", null];
        yield 'trimmed' => ['  iPhone  ', 'iPhone'];
        yield 'control characters removed' => ["Pixel\u{0007} 8\n", 'Pixel 8'];
        yield 'cut to max length' => [str_repeat('ä', Defaults::METHOD_NAME_MAX_LENGTH + 5), str_repeat('ä', Defaults::METHOD_NAME_MAX_LENGTH)];
    }

    #[DataProvider('methodNameProvider')]
    public function testStartTotpSetupStoresNormalisedName(?string $name, ?string $expected): void
    {
        $setup = $this->manager->startTotpSetup(self::USER, 'jane', $name);

        static::assertSame($expected, $this->methods->rows[$setup['methodId']]->name);
    }

    public function testProfileTotpSetupIsRefusedWhenTotpIsNotEnabled(): void
    {
        $this->enabled = [MethodType::Email];

        try {
            $this->manager->startTotpSetup(self::USER, 'jane');
            static::fail('expected 403');
        } catch (ManagementException $e) {
            static::assertSame(403, $e->getStatusCode());
            static::assertSame('MUCKI_ADMIN_2FA__METHOD_NOT_ALLOWED', $e->getErrorCode());
        }
        static::assertSame([], $this->methods->rows);
    }

    /**
     * The forced setup keeps its own rule (SetupMethodOffer): TOTP is the fallback when nothing is offerable.
     */
    public function testForcedTotpSetupIsNotGatedByEnabledMethods(): void
    {
        $this->enabled = [MethodType::Email];
        $issued = $this->challenges->issue(self::USER, 'administration', ['write'], 'setup');

        $setup = $this->manager->startChallengeSetup($this->challenges->resolve($issued->token, 'administration'));

        static::assertSame('totp', $this->methods->rows[$setup['methodId']]->type);
    }

    /**
     * M4: the forced TOTP setup honours SetupMethodOffer; with only e-mail offered the route must not enrol TOTP.
     */
    public function testForcedTotpSetupIsRefusedWhenOnlyEmailIsOffered(): void
    {
        $this->enabled = [MethodType::Email];
        $this->emailOnly = true;
        $issued = $this->challenges->issue(self::USER, 'administration', ['write'], 'setup');

        try {
            $this->manager->startChallengeSetup($this->challenges->resolve($issued->token, 'administration'));
            static::fail('expected 400');
        } catch (ManagementException $e) {
            static::assertSame(400, $e->getStatusCode());
            static::assertSame(ManagementException::CODE_INVALID_INPUT, $e->getErrorCode());
        }
        static::assertSame([], $this->methods->rows);
    }

    public function testStatusCountsAnUndecryptableEmailMethodAsConfigured(): void
    {
        $this->policy = Policy::Required;
        $this->states->save(new UserState(self::USER, $this->clock->now()->modify('-8 days'), null, false, null, null, 0, null, null));
        $this->addUndecryptableEmailMethod('em');

        $status = $this->report->status(self::USER);
        $summary = $this->report->usersStatus([self::USER])[self::USER];

        static::assertTrue($status['configured']);
        static::assertFalse($status['setupRequired']);
        static::assertNull($status['graceEndsAt']);
        static::assertFalse($status['methods'][0]['usable']);
        static::assertTrue($summary['configured']);
        static::assertSame([], $summary['types'], 'types stay usable-only');
    }

    public function testStatusMarksAnEmailMethodWithChangedAddressUnusable(): void
    {
        $this->addEmailMethod('em');
        $this->changeAddress('new@example.test');

        $status = $this->report->status(self::USER);

        static::assertFalse($status['configured']);
        static::assertCount(1, $status['methods']);
        static::assertSame('email', $status['methods'][0]['type']);
        static::assertFalse($status['methods'][0]['usable']);
        static::assertSame('n***@example.test', $status['methods'][0]['emailHint']);
    }

    public function testStatusListsUsableMethodsWithEmailHint(): void
    {
        $this->addMethod('aa');
        $this->addEmailMethod('em');

        $status = $this->report->status(self::USER);

        static::assertTrue($status['configured']);
        $byId = array_column($status['methods'], null, 'id');
        static::assertTrue($byId['aa']['usable']);
        static::assertArrayNotHasKey('emailHint', $byId['aa']);
        static::assertTrue($byId['em']['usable']);
        static::assertSame('j***@example.test', $byId['em']['emailHint']);
        static::assertFalse($this->logger->has(self::USER_EMAIL));
    }

    public function testUnusableOnlyMethodUnderRequiredPolicyMeansSetupRequired(): void
    {
        $this->policy = Policy::Required;
        $this->states->save(new UserState(self::USER, $this->clock->now()->modify('-8 days'), null, false, null, null, 0, null, null));
        $this->addEmailMethod('em');
        $this->changeAddress('new@example.test');

        $status = $this->report->status(self::USER);

        static::assertFalse($status['configured']);
        static::assertTrue($status['setupRequired']);
        static::assertSame('2026-06-14T12:00:00+00:00', $status['graceEndsAt']);
    }

    /**
     * @return iterable<string, array{0: list<MethodType>, 1: bool, 2: bool, 3: bool}>
     */
    public static function emailSetupAllowedProvider(): iterable
    {
        yield 'email not enabled' => [[MethodType::Totp], true, true, false];
        yield 'email only allowed, no method' => [[MethodType::Totp, MethodType::Email], true, false, true];
        yield 'not email only, no method' => [[MethodType::Totp, MethodType::Email], false, false, false];
        yield 'not email only, totp present' => [[MethodType::Totp, MethodType::Email], false, true, true];
    }

    /**
     * @param list<MethodType> $enabled
     */
    #[DataProvider('emailSetupAllowedProvider')]
    public function testStatusEmailSetupAllowed(array $enabled, bool $emailOnly, bool $withTotp, bool $expected): void
    {
        $this->enabled = $enabled;
        $this->emailOnly = $emailOnly;
        if ($withTotp) {
            $this->addMethod('aa');
        }

        static::assertSame($expected, $this->report->status(self::USER)['emailSetupAllowed']);
    }

    public function testEmailSetupNotAllowedWithUsableEmailMethodOrWithoutAddress(): void
    {
        $this->enabled = [MethodType::Totp, MethodType::Email];
        $this->emailOnly = true;
        $this->addEmailMethod('em');
        static::assertFalse($this->report->status(self::USER)['emailSetupAllowed']);

        $this->changeAddress('new@example.test');
        static::assertTrue($this->report->status(self::USER)['emailSetupAllowed'], 're-confirm after address change');

        $this->changeAddress(' ');
        static::assertFalse($this->report->status(self::USER)['emailSetupAllowed']);
    }

    /**
     * Spec 3.1: removing the second-to-last method so that only e-mail remains is allowed (no lock-out).
     */
    public function testRemovingTotpSoThatOnlyEmailRemainsIsAllowedWithoutEmailOnly(): void
    {
        $this->enabled = [MethodType::Totp, MethodType::Email];
        $this->addMethod('aa');
        $this->addEmailMethod('em');
        (new RecoveryCodeService($this->codes))->regenerate(self::USER);

        $this->manager->removeMethod(self::USER, 'aa');

        static::assertSame(['em'], array_keys($this->methods->rows));
        static::assertSame(10, $this->report->status(self::USER)['recoveryRemaining']);
        static::assertTrue($this->report->status(self::USER)['configured']);
    }

    public function testStatusListsOnlyConfirmedMethods(): void
    {
        $this->addMethod('aa');
        $this->addMethod('pending', false);
        (new RecoveryCodeService($this->codes))->regenerate(self::USER);

        $status = $this->report->status(self::USER);

        static::assertSame('optional', $status['policy']);
        static::assertTrue($status['configured']);
        static::assertCount(1, $status['methods']);
        static::assertSame('aa', $status['methods'][0]['id']);
        static::assertSame('totp', $status['methods'][0]['type']);
        static::assertNull($status['methods'][0]['lastUsedAt']);
        static::assertSame(10, $status['recoveryRemaining']);
        static::assertFalse($status['setupRequired']);
        static::assertFalse($status['inGrace']);
        static::assertFalse($status['exempt']);
    }

    public function testStatusDoesNotStartGracePeriod(): void
    {
        $this->policy = Policy::Required;

        $status = $this->report->status(self::USER);

        static::assertTrue($status['inGrace']);
        static::assertFalse($status['setupRequired']);
        static::assertNull($status['graceEndsAt']);
        static::assertNull($this->states->get(self::USER)->graceStartedAt);
    }

    public function testStatusGraceExpiredMeansSetupRequired(): void
    {
        $this->policy = Policy::Required;
        $this->states->save(new UserState(self::USER, $this->clock->now()->modify('-8 days'), null, false, null, null, 0, null, null));

        $status = $this->report->status(self::USER);

        static::assertTrue($status['setupRequired']);
        static::assertFalse($status['inGrace']);
        static::assertSame('2026-06-14T12:00:00+00:00', $status['graceEndsAt']);
    }

    public function testStatusInGraceShowsEnd(): void
    {
        $this->policy = Policy::Required;
        $this->states->save(new UserState(self::USER, $this->clock->now()->modify('-2 days'), null, false, null, null, 0, null, null));

        $status = $this->report->status(self::USER);

        static::assertTrue($status['inGrace']);
        static::assertSame('2026-06-20T12:00:00+00:00', $status['graceEndsAt']);
    }

    public function testStatusExemptUserNeverNeedsSetup(): void
    {
        $this->policy = Policy::Required;
        $this->states->save(new UserState(self::USER, $this->clock->now()->modify('-30 days'), null, true, null, null, 0, null, null));

        $status = $this->report->status(self::USER);

        static::assertTrue($status['exempt']);
        static::assertFalse($status['setupRequired']);
        static::assertFalse($status['inGrace']);
    }

    public function testUsersStatus(): void
    {
        $this->addMethod('aa');
        $this->states->save(new UserState(self::ADMIN, null, null, true, null, null, 0, null, null));

        $list = $this->report->usersStatus([self::USER, self::ADMIN]);

        static::assertSame(['configured' => true, 'exempt' => false, 'inGrace' => false, 'types' => ['totp']], $list[self::USER]);
        static::assertSame(['configured' => false, 'exempt' => true, 'inGrace' => false, 'types' => []], $list[self::ADMIN]);
    }

    public function testAuthorizeAdministration(): void
    {
        $this->users->add(new UserInfo('bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 'op', null, false));
        $op = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';

        $this->manager->authorizeAdministration(self::USER, $op);
        $this->manager->authorizeAdministration(self::ADMIN, $this->adminActor());

        foreach ([[self::USER, self::USER, 403], [self::ADMIN, $op, 403], ['dddddddddddddddddddddddddddddddd', $op, 404]] as [$target, $actor, $status]) {
            try {
                $this->manager->authorizeAdministration($target, $actor);
                static::fail('expected ' . $status);
            } catch (ManagementException $e) {
                static::assertSame($status, $e->getStatusCode());
            }
        }
    }

    private function adminActor(): string
    {
        $this->users->add(new UserInfo('eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee', 'root2', null, true));

        return 'eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee';
    }

    public function testListAndRevokeDevices(): void
    {
        $this->addDevice('d1');
        $this->devices->insert(new TrustedDeviceRecord('d2', self::ADMIN, 'h2', null, $this->clock->now()->modify('+1 day'), null, $this->clock->now()));

        $list = $this->manager->listDevices(self::USER);
        static::assertCount(1, $list);
        static::assertSame('d1', $list[0]['id']);
        static::assertSame('Firefox', $list[0]['name']);
        static::assertArrayNotHasKey('tokenHash', $list[0]);
        static::assertStringNotContainsString('hd1', (string) json_encode($list));

        try {
            $this->manager->revokeDevice(self::USER, 'd2');
            static::fail('foreign device must be 404');
        } catch (ManagementException $e) {
            static::assertSame(404, $e->getStatusCode());
        }
        static::assertCount(2, $this->devices->rows);

        $this->manager->revokeDevice(self::USER, 'd1');
        static::assertCount(1, $this->devices->rows);
        static::assertTrue($this->logger->has('device_revoked'));
    }

    public function testStartChallengeSetupReusesPendingMethod(): void
    {
        $issued = $this->challenges->issue(self::USER, 'administration', ['write'], 'setup');
        $challenge = $this->challenges->resolve($issued->token, 'administration');

        $first = $this->manager->startChallengeSetup($challenge);
        $again = $this->manager->startChallengeSetup($this->challenges->resolve($issued->token, 'administration'));

        static::assertSame($first['methodId'], $again['methodId']);
        static::assertSame($first['secret'], $again['secret']);
        static::assertCount(1, $this->methods->rows);
        static::assertStringContainsString('jane', $first['uri']);
        static::assertSame($first['methodId'], $this->challengeRows->findByTokenHash(hash('sha256', $issued->token))?->pendingMethodId);
        static::assertSame(0, $this->challengeRows->findByTokenHash(hash('sha256', $issued->token))?->attempts);
    }

    public function testStartChallengeSetupUsesEmailWhenUsernameEmpty(): void
    {
        $this->users->add(new UserInfo('ffffffffffffffffffffffffffffffff', '', 'mail@example.test', false));
        $issued = $this->challenges->issue('ffffffffffffffffffffffffffffffff', 'administration', ['write'], 'setup');

        $setup = $this->manager->startChallengeSetup($this->challenges->resolve($issued->token, 'administration'));

        static::assertStringContainsString('mail%40example.test', $setup['uri']);
    }
}
