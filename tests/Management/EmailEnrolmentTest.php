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
use MuckiAdmin2FA\Enrolment\EnrolmentContext;
use MuckiAdmin2FA\Management\ManagementException;
use MuckiAdmin2FA\Persistence\ChallengeRecord;
use MuckiAdmin2FA\Persistence\MethodRecord;
use MuckiAdmin2FA\Recovery\RecoveryCodeService;
use MuckiAdmin2FA\tests\Support\ManagementTestBehaviour;
use PHPUnit\Framework\TestCase;

/**
 * E-mail enrolment: profile setup (start, resend, confirm, operator gate) and the forced setup at login.
 */
final class EmailEnrolmentTest extends TestCase
{
    use ManagementTestBehaviour;

    protected function setUp(): void
    {
        $this->setUpManagement();
        $this->enabled = [MethodType::Totp, MethodType::Email];
    }

    private static function profile(): EnrolmentContext
    {
        return new EnrolmentContext(EnrolmentContext::VIA_PROFILE, '192.0.2.10', 'UnitBrowser');
    }

    private function addTotpMethod(string $id): void
    {
        $now = $this->clock->now();
        $this->methods->insert(new MethodRecord($id, self::USER, 'totp', null, 'enc', $now, null, null, $now));
    }

    private function advance(int $seconds): void
    {
        $this->clock->current = $this->clock->current->modify('+' . $seconds . ' seconds');
    }

    private function profileChallenge(string $methodId): ChallengeRecord
    {
        $row = $this->challengeRows->findOpenByPendingMethod(self::USER, $methodId);
        static::assertNotNull($row);

        return $row;
    }

    /**
     * @return array{methodId: string, emailHint: string, resendIn: int}
     */
    private function start(): array
    {
        return $this->enrolment->startEmailSetup(self::USER);
    }

    /**
     * @return array{resendIn: int}
     */
    private function resend(string $methodId): array
    {
        return $this->enrolment->resendEmailSetup(self::USER, $methodId);
    }

    /**
     * @return list<string>|null
     */
    private function confirm(string $methodId, string $code): ?array
    {
        return $this->enrolment->confirmEmailSetup(self::USER, $methodId, $code, self::profile());
    }

    private function code(): string
    {
        return (string) $this->email->lastCode();
    }

    /**
     * @return list<ChallengeRecord>
     */
    private function openChallenges(): array
    {
        return array_values(
            array_filter($this->challengeRows->rows, static fn (ChallengeRecord $c): bool => $c->consumedAt === null)
        );
    }

    private function assertRefused(int $status, string $code, callable $call): void
    {
        try {
            $call();
            static::fail('expected ' . $code);
        } catch (ManagementException $e) {
            static::assertSame($status, $e->getStatusCode());
            static::assertSame($code, $e->getErrorCode());
        }
    }

    /**
     * @return array{methodId: string, emailHint: string, resendIn: int}
     */
    private function startWithTotp(): array
    {
        $this->addTotpMethod('totp1');

        return $this->start();
    }

    public function testProfileStartCreatesPendingMethodAndProfileChallengeAndSendsTheCode(): void
    {
        $this->emailOnly = true;

        $setup = $this->start();

        static::assertMatchesRegularExpression('/^[0-9a-f]{32}$/', $setup['methodId']);
        static::assertSame('j***@example.test', $setup['emailHint']);
        static::assertContains($setup['resendIn'], [59, 60]);
        $method = $this->pendingMethod($setup['methodId']);
        static::assertNotNull($method);
        static::assertSame('email', $method->type);
        static::assertNull($method->name);
        static::assertTrue($this->usableMethods()->isUsable($method, self::USER_EMAIL));
        $row = $this->profileChallenge($setup['methodId']);
        static::assertSame(Defaults::PURPOSE_PROFILE, $row->purpose);
        static::assertSame('administration', $row->clientId);
        static::assertSame([], $row->scopes);
        static::assertSame(0, $row->attempts);
        static::assertEquals($this->clock->now()->modify('+600 seconds'), $row->expiresAt);
        static::assertCount(1, $this->email->transport->sent);
        static::assertNotNull($this->email->lastCode());
        static::assertFalse($this->logger->has(self::USER_EMAIL));
        static::assertFalse($this->logger->has($this->code()));
    }

    public function testConfirmFirstMethodReturnsRecoveryCodesNotifiesAndConsumesTheChallenge(): void
    {
        $this->emailOnly = true;
        $setup = $this->start();
        $code = $this->code();

        $codes = $this->confirm($setup['methodId'], $code);

        static::assertIsArray($codes);
        static::assertCount(Defaults::RECOVERY_CODE_COUNT, $codes);
        $method = $this->methods->find(self::USER, $setup['methodId']);
        static::assertNotNull($method?->confirmedAt);
        static::assertSame('profile', $method->confirmedVia);
        static::assertSame('192.0.2.10', $method->confirmedIp);
        static::assertSame([[self::USER, $setup['methodId']]], $this->notifications->calls);
        static::assertTrue($this->logger->has('method_added'));
        static::assertNull($this->challengeRows->findOpenByPendingMethod(self::USER, $setup['methodId']));
        static::assertFalse($this->logger->has($code));
        static::assertFalse($this->logger->has(self::USER_EMAIL));
        static::assertTrue($this->report->status(self::USER)['configured']);
    }

    public function testConfirmFurtherMethodReturnsNoRecoveryCodes(): void
    {
        $setup = $this->startWithTotp();

        $codes = $this->confirm($setup['methodId'], $this->code());

        static::assertSame([], $codes);
    }

    public function testWrongCodeIsNullAndFiveWrongCodesExhaustTheChallenge(): void
    {
        $setup = $this->startWithTotp();
        $code = $this->code();
        $wrong = $code === '000000' ? '111111' : '000000';

        for ($i = 0; $i < Defaults::CHALLENGE_MAX_ATTEMPTS; ++$i) {
            static::assertNull($this->confirm($setup['methodId'], $wrong));
        }

        static::assertNull($this->confirm($setup['methodId'], $code));
        static::assertSame(Defaults::CHALLENGE_MAX_ATTEMPTS, $this->profileChallenge($setup['methodId'])->attempts);
        static::assertNotNull($this->pendingMethod($setup['methodId']), 'still unconfirmed');
        static::assertSame([], $this->notifications->calls);
    }

    public function testConfirmAfterTheChallengeExpiredIsNull(): void
    {
        $setup = $this->startWithTotp();
        $this->advance(Defaults::EMAIL_CODE_TTL_SECONDS + 1);

        static::assertNull(
            $this->confirm($setup['methodId'], $this->code())
        );
        static::assertNotNull($this->pendingMethod($setup['methodId']));
    }

    public function testConfirmAfterTheAddressChangedSinceStartIsNull(): void
    {
        $setup = $this->startWithTotp();
        $this->changeAddress('new@example.test');

        static::assertNull(
            $this->confirm($setup['methodId'], $this->code())
        );
        static::assertNotNull($this->pendingMethod($setup['methodId']));
    }

    public function testConfirmUnknownConfirmedOrForeignTypeMethodIsNotFound(): void
    {
        $this->addTotpMethod('totp1');
        $this->addEmailMethod('confirmed');
        $now = $this->clock->now();
        $pendingTotp = new MethodRecord('pendingtotp', self::USER, 'totp', null, 'enc', null, null, null, $now);
        $this->methods->insert($pendingTotp);

        foreach (['unknown', 'confirmed', 'pendingtotp'] as $id) {
            $this->assertRefused(
                404,
                ManagementException::CODE_NOT_FOUND,
                fn () => $this->confirm($id, '123456')
            );
        }
    }

    public function testStartIsRefusedWhenEmailIsNotEnabled(): void
    {
        $this->enabled = [MethodType::Totp];
        $this->emailOnly = true;

        $this->assertRefused(403, ManagementException::CODE_METHOD_NOT_ALLOWED, fn () => $this->start());
        static::assertSame([], $this->methods->rows);
        static::assertSame([], $this->email->transport->sent);
    }

    public function testStartWithoutOtherMethodIsRefusedUnlessEmailOnlyIsAllowed(): void
    {
        (new RecoveryCodeService($this->codes))->regenerate(self::USER);

        $this->assertRefused(403, ManagementException::CODE_METHOD_NOT_ALLOWED, fn () => $this->start());
        static::assertSame([], $this->methods->rows, 'recovery codes are not another method');
        static::assertSame([], $this->challengeRows->rows);

        $this->addTotpMethod('totp1');
        static::assertArrayHasKey('methodId', $this->start());
    }

    public function testAnUnusableEmailMethodIsNotAnotherMethodForTheGate(): void
    {
        $this->addEmailMethod('old', 'old@example.test');

        $this->assertRefused(403, ManagementException::CODE_METHOD_NOT_ALLOWED, fn () => $this->start());
    }

    public function testConfirmReChecksTheGate(): void
    {
        $setup = $this->startWithTotp();
        $this->enabled = [MethodType::Totp];

        $this->assertRefused(
            403,
            ManagementException::CODE_METHOD_NOT_ALLOWED,
            fn () => $this->confirm($setup['methodId'], $this->code())
        );
        static::assertNotNull($this->pendingMethod($setup['methodId']));
        static::assertSame(0, $this->profileChallenge($setup['methodId'])->attempts);
    }

    public function testStartIsRefusedWhenAUsableEmailMethodExists(): void
    {
        $this->addTotpMethod('totp1');
        $this->addEmailMethod('em');

        $this->assertRefused(400, ManagementException::CODE_INVALID_INPUT, fn () => $this->start());
        static::assertCount(2, $this->methods->rows);
    }

    public function testStartWithoutAddressIsInvalidInput(): void
    {
        $this->emailOnly = true;
        $this->changeAddress('  ');

        $this->assertRefused(400, ManagementException::CODE_INVALID_INPUT, fn () => $this->start());
        static::assertSame([], $this->methods->rows);
    }

    public function testReConfirmAfterAddressChangeReplacesTheUnusableMethod(): void
    {
        $this->addTotpMethod('totp1');
        $this->addEmailMethod('old', 'old@example.test');

        $setup = $this->start();
        $this->confirm($setup['methodId'], $this->code());

        static::assertNull($this->methods->find(self::USER, 'old'));
        $emails = array_values(
            array_filter($this->methods->rows, static fn (MethodRecord $m): bool => $m->type === 'email')
        );
        static::assertCount(1, $emails);
        static::assertSame($setup['methodId'], $emails[0]->id);
        static::assertTrue($this->usableMethods()->isUsable($emails[0], self::USER_EMAIL));
    }

    /**
     * M3: an address-changed or undecryptable e-mail method that appeared after the start (parallel forced setup,
     * direct SQL) is removed once the new e-mail method is confirmed, so the user keeps one e-mail method.
     */
    public function testConfirmRemovesOtherUnusableEmailMethods(): void
    {
        $setup = $this->startWithTotp();
        $this->addEmailMethod('stale', 'old@example.test');
        $now = $this->clock->now();
        $this->methods->insert(new MethodRecord('broken', self::USER, 'email', null, 'v1:garbage', $now, null, null, $now));

        $this->confirm($setup['methodId'], $this->code());

        $emails = array_filter($this->methods->rows, static fn (MethodRecord $m): bool => $m->type === 'email');
        static::assertSame([$setup['methodId']], array_keys($emails));
        static::assertNotNull($this->methods->find(self::USER, 'totp1'));
        static::assertTrue($this->logger->has('method_removed'));
    }

    /**
     * A pending e-mail method of an open forced-setup challenge (parallel login) survives a profile start; an orphan
     * pending e-mail method (no open challenge) is removed.
     */
    public function testProfileStartKeepsThePendingMethodOfAnOpenForcedSetup(): void
    {
        $this->emailOnly = true;
        $this->addTotpMethod('totp1');
        $forced = $this->setupChallenge();
        $forcedMethod = $this->enrolment->startChallengeEmailSetup($forced);
        $this->addEmailMethod('orphan', null, false);

        $setup = $this->start();

        static::assertNotNull($this->pendingMethod($forcedMethod), 'the forced setup is not broken');
        static::assertSame($forcedMethod, $this->challengeRows->rows[$forced->id]->pendingMethodId);
        static::assertNull($this->challengeRows->rows[$forced->id]->consumedAt);
        static::assertNull($this->methods->find(self::USER, 'orphan'));
        static::assertNotNull($this->pendingMethod($setup['methodId']));
    }

    /**
     * Two parallel profile setups: once one e-mail method is confirmed, the other cannot be confirmed as well.
     */
    public function testConfirmIsRefusedWhenAUsableEmailMethodAppearedInTheMeantime(): void
    {
        $setup = $this->startWithTotp();
        $this->addEmailMethod('parallel');

        $this->assertRefused(
            400,
            ManagementException::CODE_INVALID_INPUT,
            fn () => $this->confirm($setup['methodId'], $this->code())
        );

        static::assertNull($this->methods->find(self::USER, $setup['methodId']), 'the obsolete pending row is removed');
        $emails = array_filter($this->methods->rows, static fn (MethodRecord $m): bool => $m->type === 'email');
        static::assertSame(['parallel'], array_keys($emails));
        static::assertSame([], $this->notifications->calls);
    }

    /**
     * Only method unusable (address changed, old recovery codes exist): the re-confirmed e-mail is the first usable one.
     */
    public function testReConfirmAsOnlyMethodReturnsFreshRecoveryCodes(): void
    {
        $this->emailOnly = true;
        $this->addEmailMethod('old', 'old@example.test');
        $old = (new RecoveryCodeService($this->codes))->regenerate(self::USER);

        $setup = $this->start();
        $codes = $this->confirm($setup['methodId'], $this->code());

        static::assertIsArray($codes);
        static::assertCount(Defaults::RECOVERY_CODE_COUNT, $codes);
        static::assertSame([], array_intersect($old, $codes));
    }

    /**
     * R20: repeated starts keep at most one pending e-mail row; the previous challenge is closed.
     */
    public function testRepeatedStartsKeepAtMostOnePendingEmailMethod(): void
    {
        $first = $this->startWithTotp();
        $firstCode = $this->code();
        $this->advance(Defaults::EMAIL_RESEND_SECONDS);

        $second = $this->start();

        static::assertNotSame($first['methodId'], $second['methodId']);
        static::assertNull($this->methods->find(self::USER, $first['methodId']));
        static::assertNotNull($this->pendingMethod($second['methodId']));
        static::assertNull($this->challengeRows->findOpenByPendingMethod(self::USER, $first['methodId']));
        static::assertCount(1, $this->methods->listUnconfirmed(self::USER));
        $this->assertRefused(
            404,
            ManagementException::CODE_NOT_FOUND,
            fn () => $this->confirm($first['methodId'], $firstCode)
        );
    }

    public function testThrottledStartKeepsTheRunningSetupAndCreatesNothing(): void
    {
        $first = $this->startWithTotp();
        $rows = array_keys($this->methods->rows);
        $challenges = count($this->openChallenges());

        try {
            $this->start();
            static::fail('expected 429');
        } catch (ManagementException $e) {
            static::assertSame(429, $e->getStatusCode());
            static::assertSame(ManagementException::CODE_EMAIL_THROTTLED, $e->getErrorCode());
        }

        static::assertSame($rows, array_keys($this->methods->rows));
        static::assertSame($challenges, count($this->openChallenges()));
        static::assertSame([], $this->confirm($first['methodId'], $this->code()));
    }

    public function testFailedSendIs503AndLeavesNoPendingSetup(): void
    {
        $this->addTotpMethod('totp1');
        $this->email->transport->failure = new \RuntimeException('smtp down');

        $this->assertRefused(503, ManagementException::CODE_EMAIL_FAILED, fn () => $this->start());

        static::assertSame(['totp1'], array_keys($this->methods->rows));
        static::assertSame([], $this->openChallenges());
        static::assertFalse($this->logger->has(self::USER_EMAIL));
    }

    public function testResendSendsANewCodeThatReplacesTheOldOne(): void
    {
        $setup = $this->startWithTotp();
        $old = $this->code();
        $this->assertRefused(
            429,
            ManagementException::CODE_EMAIL_THROTTLED,
            fn () => $this->resend($setup['methodId'])
        );
        $this->advance(Defaults::EMAIL_RESEND_SECONDS);

        $resend = $this->resend($setup['methodId']);

        static::assertContains($resend['resendIn'], [59, 60]);
        static::assertCount(2, $this->email->transport->sent);
        $new = $this->code();
        if ($new !== $old) {
            static::assertNull($this->confirm($setup['methodId'], $old));
        }
        static::assertSame([], $this->confirm($setup['methodId'], $new));
    }

    public function testResendWithoutOpenChallengeIsInvalidInputAndUnknownMethodNotFound(): void
    {
        $setup = $this->startWithTotp();
        $this->advance(Defaults::EMAIL_CODE_TTL_SECONDS + 1);

        $this->assertRefused(

            400,

            ManagementException::CODE_INVALID_INPUT,

            fn () => $this->resend($setup['methodId'])

        );
        $this->assertRefused(404, ManagementException::CODE_NOT_FOUND, fn () => $this->resend('unknown'));
        static::assertCount(1, $this->email->transport->sent);
    }

    public function testResendAfterAddressChangeIsInvalidInput(): void
    {
        $setup = $this->startWithTotp();
        $this->advance(Defaults::EMAIL_RESEND_SECONDS);
        $this->changeAddress('new@example.test');

        $this->assertRefused(

            400,

            ManagementException::CODE_INVALID_INPUT,

            fn () => $this->resend($setup['methodId'])

        );
        static::assertCount(1, $this->email->transport->sent);
    }

    public function testResendReChecksTheGate(): void
    {
        $setup = $this->startWithTotp();
        $this->advance(Defaults::EMAIL_RESEND_SECONDS);
        $this->enabled = [MethodType::Totp];

        $this->assertRefused(

            403,

            ManagementException::CODE_METHOD_NOT_ALLOWED,

            fn () => $this->resend($setup['methodId'])

        );
    }

    private function setupChallenge(string $purpose = 'setup'): Challenge
    {
        $issued = $this->challenges->issue(self::USER, 'administration', ['write'], $purpose);

        return $this->challenges->resolve($issued->token, 'administration');
    }

    private function reload(Challenge $c): Challenge
    {
        $pending = $this->challengeRows->rows[$c->id]->pendingMethodId;

        return new Challenge($c->id, $c->userId, $c->clientId, $c->scopes, $c->purpose, $pending, $c->expiresAt);
    }

    private function allowEmailSetup(): void
    {
        $this->enabled = [MethodType::Totp, MethodType::Email];
        $this->emailOnly = true;
    }

    public function testChallengeEmailSetupCreatesAPendingEmailMethodBoundToTheAddress(): void
    {
        $this->allowEmailSetup();
        $challenge = $this->setupChallenge();

        $id = $this->enrolment->startChallengeEmailSetup($challenge);

        $method = $this->methods->find(self::USER, $id);
        static::assertNotNull($method);
        static::assertSame('email', $method->type);
        static::assertNull($method->name);
        static::assertNull($method->confirmedAt);
        static::assertTrue($this->usableMethods()->isUsable($method, 'Jane@Example.test '));
        static::assertFalse($this->usableMethods()->isUsable($method, 'other@example.test'));
        static::assertSame($id, $this->reload($challenge)->pendingMethodId);
        static::assertSame(0, $this->challengeRows->rows[$challenge->id]->attempts);
    }

    public function testChallengeEmailSetupReusesOnlyAStillUsablePendingEmailMethod(): void
    {
        $this->allowEmailSetup();
        $challenge = $this->setupChallenge();
        $first = $this->enrolment->startChallengeEmailSetup($challenge);

        static::assertSame($first, $this->enrolment->startChallengeEmailSetup($this->reload($challenge)));
        static::assertCount(1, $this->methods->rows);

        $this->changeAddress('changed@example.test');
        $second = $this->enrolment->startChallengeEmailSetup($this->reload($challenge));

        static::assertNotSame($first, $second);
        static::assertSame($second, $this->reload($challenge)->pendingMethodId);
    }

    public function testSwitchingBetweenTotpAndEmailPendingMethods(): void
    {
        $this->allowEmailSetup();
        $challenge = $this->setupChallenge();

        $totp = $this->manager->startChallengeSetup($challenge)['methodId'];
        $email = $this->enrolment->startChallengeEmailSetup($this->reload($challenge));
        static::assertNotSame($totp, $email);
        static::assertSame($email, $this->reload($challenge)->pendingMethodId);

        $totpAgain = $this->manager->startChallengeSetup($this->reload($challenge))['methodId'];
        static::assertNotSame($email, $totpAgain);
        static::assertSame('totp', $this->methods->find(self::USER, $totpAgain)?->type);
        static::assertSame($totpAgain, $this->reload($challenge)->pendingMethodId);
        static::assertSame($totpAgain, $this->manager->startChallengeSetup($this->reload($challenge))['methodId']);

        $emailAgain = $this->enrolment->startChallengeEmailSetup($this->reload($challenge));
        static::assertSame('email', $this->methods->find(self::USER, $emailAgain)?->type);
        static::assertSame($emailAgain, $this->reload($challenge)->pendingMethodId);
        static::assertSame([$emailAgain], array_keys($this->methods->rows), 'replaced pending methods are removed');
    }

    /**
     * A parallel mucki_2fa grant confirms the old pending method between the lookup and the delete.
     */
    public function testPendingMethodConfirmedInParallelIsNotDeletedWhenReplaced(): void
    {
        $this->allowEmailSetup();
        $challenge = $this->setupChallenge();
        $totp = $this->manager->startChallengeSetup($challenge)['methodId'];
        $this->methods->confirmRightBeforeNextDeleteUnconfirmed = true;

        $this->enrolment->startChallengeEmailSetup($this->reload($challenge));

        $method = $this->methods->find(self::USER, $totp);
        static::assertNotNull($method, 'the freshly confirmed method survives');
        static::assertNotNull($method->confirmedAt);
    }

    public function testReplacingAnUnusablePendingEmailMethodRemovesItButNeverAConfirmedMethod(): void
    {
        $this->allowEmailSetup();
        $this->addTotpMethod('confirmed1');
        $challenge = $this->setupChallenge();
        $first = $this->enrolment->startChallengeEmailSetup($challenge);
        $this->changeAddress('changed@example.test');

        $second = $this->enrolment->startChallengeEmailSetup($this->reload($challenge));

        static::assertNull($this->methods->find(self::USER, $first));
        static::assertNotNull($this->methods->find(self::USER, $second));
        static::assertNotNull($this->methods->find(self::USER, 'confirmed1'));

        $this->challengeRows->setPendingMethod($challenge->id, 'confirmed1');
        $this->manager->startChallengeSetup($this->reload($challenge));
        static::assertNotNull($this->methods->find(self::USER, 'confirmed1'), 'a confirmed method is never deleted');
    }

    public function testChallengeEmailSetupRefusedWhenEmailIsNotOffered(): void
    {
        $this->enabled = [MethodType::Email];
        $this->emailOnly = false;

        $this->expectException(ManagementException::class);
        try {
            $this->enrolment->startChallengeEmailSetup($this->setupChallenge());
        } finally {
            static::assertSame([], $this->methods->rows);
        }
    }

    public function testChallengeEmailSetupRefusedForNonSetupPurpose(): void
    {
        $this->allowEmailSetup();

        $this->expectException(ManagementException::class);
        try {
            $this->enrolment->startChallengeEmailSetup($this->setupChallenge('login'));
        } finally {
            static::assertSame([], $this->methods->rows);
        }
    }

    public function testChallengeEmailSetupRefusedWithoutAddress(): void
    {
        $this->allowEmailSetup();
        $this->changeAddress('  ');

        $this->expectException(ManagementException::class);
        try {
            $this->enrolment->startChallengeEmailSetup($this->setupChallenge());
        } finally {
            static::assertSame([], $this->methods->rows);
        }
    }
}
