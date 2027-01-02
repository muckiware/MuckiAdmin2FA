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
namespace MuckiAdmin2FA\Passkey;

use MuckiAdmin2FA\Audit\AuditEvent;
use MuckiAdmin2FA\Audit\AuditLogger;
use MuckiAdmin2FA\Persistence\MethodStorage;
use MuckiAdmin2FA\Persistence\PasskeyRecord;
use MuckiAdmin2FA\Persistence\PasskeyStorage;
use MuckiAdmin2FA\Service\Clock;
use Shopware\Core\Framework\Uuid\Uuid;

/**
 * Verifies an assertion against the stored credential of the relying party: credential lookup, user binding,
 * signature (PasskeyVerifier), signature counter (spec §3.6) and the usage update.
 */
final readonly class PasskeyAuthenticator
{
    public function __construct(
        private PasskeyStorage $passkeys,
        private MethodStorage $methods,
        private PasskeyVerifier $verifier,
        private AuditLogger $audit,
        private Clock $clock,
    ) {
    }

    /**
     * @param string      $challenge      raw bytes of the challenge that was handed out
     * @param string|null $expectedUserId hex user id the credential must belong to (second factor, confirmation)
     *
     * @throws PasskeyException
     *
     * @return PasskeyRecord the record with the new counter
     */
    public function authenticate(PasskeyAssertion $a, string $challenge, RelyingParty $rp, ?string $expectedUserId): PasskeyRecord
    {
        $record = $this->passkeys->findByCredential($a->credentialId, $rp->id)
            ?? throw PasskeyException::unknownCredential();
        $this->assertUser($record, $a, $expectedUserId);

        $counter = $this->verifier->verifyAssertion($rp, $a, $record->publicKey, $challenge);
        if ($record->signCount > 0 && $counter <= $record->signCount) {
            $this->auditCounterMismatch($record, $counter);

            throw PasskeyException::counter();
        }

        $now = $this->clock->now();
        if (!$this->passkeys->updateUsage($record->methodId, $record->signCount, $counter, $now)) {
            $this->assertUsageRace($record, $counter);
        }
        $this->methods->markUsedAt($record->methodId, $now);

        return $this->withUsage($record, $counter, $now);
    }

    /**
     * The conditional usage update affected no row. With a counter this is a clone/replay signal; for 0/0
     * authenticators an unchanged row is normal (R4), unless the passkey was deleted meanwhile.
     */
    private function assertUsageRace(PasskeyRecord $record, int $counter): void
    {
        if ($counter > 0) {
            $this->auditCounterMismatch($record, $counter);

            throw PasskeyException::counter();
        }
        if ($this->passkeys->find($record->methodId) === null) {
            throw PasskeyException::unknownCredential();
        }
    }

    private function assertUser(PasskeyRecord $record, PasskeyAssertion $a, ?string $expectedUserId): void
    {
        if ($a->userHandle !== null && !hash_equals(Uuid::fromHexToBytes($record->userId), $a->userHandle)) {
            throw PasskeyException::userMismatch();
        }
        if ($expectedUserId !== null && strtolower($expectedUserId) !== $record->userId) {
            throw PasskeyException::userMismatch();
        }
    }

    private function auditCounterMismatch(PasskeyRecord $record, int $counter): void
    {
        $this->audit->log(AuditEvent::PasskeyCounterMismatch, [
            'user' => $record->userId,
            'method' => $record->methodId,
            'host' => $record->rpId,
            'stored' => (string) $record->signCount,
            'received' => (string) $counter,
        ]);
    }

    private function withUsage(PasskeyRecord $r, int $counter, \DateTimeImmutable $at): PasskeyRecord
    {
        return new PasskeyRecord(
            $r->methodId,
            $r->userId,
            $r->credentialId,
            $r->publicKey,
            $r->rpId,
            $counter,
            $r->aaguid,
            $r->transports,
            $r->createdAt,
            $at,
        );
    }
}
