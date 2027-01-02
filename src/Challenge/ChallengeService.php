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
namespace MuckiAdmin2FA\Challenge;

use MuckiAdmin2FA\Audit\AuditEvent;
use MuckiAdmin2FA\Audit\AuditLogger;
use MuckiAdmin2FA\Core\Defaults;
use MuckiAdmin2FA\Persistence\ChallengeRecord;
use MuckiAdmin2FA\Persistence\ChallengeStorage;
use MuckiAdmin2FA\Service\Clock;
use Shopware\Core\Framework\Uuid\Uuid;

/**
 * Issues and resolves short-lived login challenges. Only the SHA-256 hash of the token is stored.
 */
final readonly class ChallengeService
{
    public function __construct(
        private ChallengeStorage $storage,
        private Clock $clock,
        private AuditLogger $audit,
    ) {
    }

    /**
     * @param list<string> $scopes
     */
    public function issue(
        string $userId,
        string $clientId,
        array $scopes,
        string $purpose,
        int $ttlSeconds = Defaults::CHALLENGE_TTL_SECONDS,
    ): IssuedChallenge {
        $token = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
        $now = $this->clock->now();
        $expiresAt = $now->modify('+' . $ttlSeconds . ' seconds');

        $this->storage->insert(new ChallengeRecord(
            Uuid::randomHex(),
            hash('sha256', $token),
            $userId,
            $clientId,
            $scopes,
            $purpose,
            null,
            0,
            $expiresAt,
            null,
            $now,
        ));

        return new IssuedChallenge($token, $expiresAt);
    }

    /**
     * @throws ChallengeException
     */
    public function resolve(string $token, string $clientId): Challenge
    {
        $row = $this->storage->findByTokenHash(hash('sha256', $token));
        if ($row === null || $row->clientId !== $clientId) {
            throw new ChallengeException(ChallengeException::INVALID);
        }
        if ($row->consumedAt !== null) {
            throw new ChallengeException(ChallengeException::CONSUMED);
        }
        if ($row->attempts >= Defaults::CHALLENGE_MAX_ATTEMPTS) {
            $this->audit->log(AuditEvent::ChallengeExhausted, ['user' => $row->userId]);

            throw new ChallengeException(ChallengeException::EXHAUSTED);
        }
        if ($row->expiresAt <= $this->clock->now()) {
            throw new ChallengeException(ChallengeException::EXPIRED);
        }

        return new Challenge($row->id, $row->userId, $row->clientId, $row->scopes, $row->purpose, $row->pendingMethodId, $row->expiresAt, $row->webauthnChallenge);
    }

    /**
     * Reserves one verification attempt BEFORE the factor is checked (hard limit under concurrency).
     * A try counts whether it succeeds or fails. ChallengeExhausted is logged on every refused
     * try: in resolve() (normal sequential flow) and here (race: limit reached between resolve and reserve).
     *
     * @throws ChallengeException exhausted
     */
    public function reserveAttempt(Challenge $c): void
    {
        if ($this->storage->reserveAttempt($c->id, Defaults::CHALLENGE_MAX_ATTEMPTS)) {
            return;
        }

        $this->audit->log(AuditEvent::ChallengeExhausted, ['user' => $c->userId]);

        throw new ChallengeException(ChallengeException::EXHAUSTED);
    }

    /**
     * @throws ChallengeException if the challenge was already consumed (also by a parallel request)
     */
    public function consume(Challenge $c): void
    {
        if (!$this->storage->markConsumed($c->id)) {
            throw new ChallengeException(ChallengeException::CONSUMED);
        }
    }

    public function attachPendingMethod(Challenge $c, string $methodId): void
    {
        $this->storage->setPendingMethod($c->id, $methodId);
    }
}
