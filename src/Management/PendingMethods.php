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

use MuckiAdmin2FA\Challenge\Challenge;
use MuckiAdmin2FA\Challenge\ChallengeService;
use MuckiAdmin2FA\Core\Defaults;
use MuckiAdmin2FA\Persistence\MethodStorage;
use MuckiAdmin2FA\Service\Clock;

/**
 * Bookkeeping of unconfirmed (pending) methods shared by the TOTP and the e-mail setup.
 */
final readonly class PendingMethods
{
    public function __construct(
        private MethodStorage $methods,
        private ChallengeService $challenges,
        private Clock $clock,
    ) {
    }

    /**
     * Attaches $methodId and deletes the challenge's previous pending method if it is still unconfirmed. Conditional
     * DELETE: a method a parallel mucki_2fa grant has just confirmed is never removed.
     */
    public function replace(Challenge $challenge, string $methodId): void
    {
        $this->challenges->attachPendingMethod($challenge, $methodId);
        if ($challenge->pendingMethodId !== null && $challenge->pendingMethodId !== $methodId) {
            $this->methods->deleteUnconfirmed($challenge->userId, $challenge->pendingMethodId);
        }
    }

    /**
     * Removes the user's unconfirmed setups older than Defaults::PENDING_METHOD_MAX_AGE_DAYS.
     */
    public function removeStale(string $userId): void
    {
        $this->methods->deleteUnconfirmedForUserOlderThan(
            $userId,
            $this->clock->now()->modify('-' . Defaults::PENDING_METHOD_MAX_AGE_DAYS . ' days')
        );
    }
}
