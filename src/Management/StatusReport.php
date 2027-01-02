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

use MuckiAdmin2FA\Core\MethodType;
use MuckiAdmin2FA\Core\Policy;
use MuckiAdmin2FA\Email\EmailAddress;
use MuckiAdmin2FA\Email\UsableMethods;
use MuckiAdmin2FA\Persistence\MethodRecord;
use MuckiAdmin2FA\Persistence\MethodStorage;
use MuckiAdmin2FA\Persistence\PasskeyStorage;
use MuckiAdmin2FA\Persistence\UserStateStorage;
use MuckiAdmin2FA\Policy\Requirement;
use MuckiAdmin2FA\Policy\RequirementEvaluator;
use MuckiAdmin2FA\Recovery\RecoveryCodeService;
use MuckiAdmin2FA\Service\Settings;

/**
 * Read-only two-factor status of users (profile, user administration, CLI). Never starts a grace period and never
 * exposes secrets, the full e-mail address or the enrolment user agent.
 *
 * @phpstan-type LastEnrolment array{at: ?string, via: ?string, ip: ?string}
 * @phpstan-type PasskeyCard array{name: ?string, rpId: string, createdAt: string, lastUsedAt: ?string}
 * @phpstan-type MethodStatus array{id: string, type: string, name: ?string, lastUsedAt: ?string, confirmedAt: ?string, confirmedVia: ?string, confirmedIp: ?string, usable: bool, emailHint?: ?string, rpId?: ?string}
 */
final readonly class StatusReport
{
    public function __construct(
        private MethodStorage $methods,
        private RecoveryCodeService $recovery,
        private UserStateStorage $states,
        private RequirementEvaluator $evaluator,
        private Settings $settings,
        private UserDirectory $users,
        private UsableMethods $usableMethods,
        private EnrolmentGate $gate,
        private PasskeyStorage $passkeys,
        private PasskeyEnrolment $passkeyEnrolment,
    ) {
    }

    /**
     * Never starts the grace period (RequirementEvaluator::peek). Lists all confirmed methods with "usable" (an
     * e-mail method whose address changed or whose binding is undecryptable is not); "configured" follows the login
     * (R26: usable methods plus undecryptable e-mail methods).
     *
     * The enrolment audit per method is the user's own data (IP and path); the user agent is not exposed here.
     * A passkey carries its host (rpId) and is usable only on that host.
     *
     * @return array{policy: string, configured: bool, methods: list<MethodStatus>, recoveryRemaining: int, inGrace: bool, graceEndsAt: ?string, setupRequired: bool, exempt: bool, emailSetupAllowed: bool, passkeySetupAllowed: bool}
     */
    public function status(string $userId): array
    {
        $email = $this->users->find($userId)?->email;
        $methods = array_map(
            fn (MethodRecord $m): array => $this->methodStatus($m, $email),
            $this->methods->listConfirmed($userId)
        );
        $usable = array_filter($methods, static fn (array $m): bool => $m['usable']);
        $configured = $this->usableMethods->configured($userId) !== [];
        $requirement = $this->evaluator->peek($userId);
        $policy = $this->settings->getPolicy();

        return [
            'policy' => $policy->value,
            'configured' => $configured,
            'methods' => $methods,
            'recoveryRemaining' => $this->recovery->remaining($userId),
            'inGrace' => $policy === Policy::Required && $requirement === Requirement::GraceHint,
            'graceEndsAt' => $configured ? null : $this->graceEndsAt($userId, $policy),
            'setupRequired' => $requirement === Requirement::SetupRequired,
            'exempt' => $this->states->get($userId)->exempt,
            'emailSetupAllowed' => $this->emailSetupAllowed($userId, $usable, $email),
            'passkeySetupAllowed' => $this->passkeyEnrolment->setupAllowed($userId),
        ];
    }

    /**
     * @return MethodStatus
     */
    private function methodStatus(MethodRecord $m, ?string $email): array
    {
        $status = [
            'id' => $m->id,
            'type' => $m->type,
            'name' => $m->name,
            'lastUsedAt' => $m->lastUsedAt?->format(\DATE_ATOM),
            'confirmedAt' => $m->confirmedAt?->format(\DATE_ATOM),
            'confirmedVia' => $m->confirmedVia,
            'confirmedIp' => $m->confirmedIp,
            'usable' => $this->usableMethods->isUsable($m, $email),
        ];
        if ($m->type === MethodType::Email->value) {
            // Masked current address: the one a (re-)confirmation sends the code to.
            $status['emailHint'] = $email === null || trim($email) === '' ? null : EmailAddress::mask($email);
        }
        if ($m->type === MethodType::Passkey->value) {
            $status['rpId'] = $this->passkeys->find($m->id)?->rpId;
        }

        return $status;
    }

    /**
     * End of the tracked grace period of a user without configured method under policy "required".
     */
    private function graceEndsAt(string $userId, Policy $policy): ?string
    {
        $state = $this->states->get($userId);
        if ($policy !== Policy::Required || $state->exempt || $state->graceStartedAt === null) {
            return null;
        }

        $days = $this->settings->getGracePeriodDays();

        return $state->graceStartedAt->modify('+' . $days . ' days')->format(\DATE_ATOM);
    }

    /**
     * The profile may offer "add e-mail": the gate allows it, there is no usable e-mail method and an address.
     *
     * @param array<array-key, MethodStatus> $usable
     */
    private function emailSetupAllowed(string $userId, array $usable, ?string $email): bool
    {
        if ($email === null || trim($email) === '') {
            return false;
        }
        if (in_array(MethodType::Email->value, array_column($usable, 'type'), true)) {
            return false;
        }

        return $this->gate->allows($userId, MethodType::Email);
    }

    /**
     * @param list<string> $userIds
     * @param bool $withEnrolment adds lastEnrolment (IP of other users) and the passkeys of the user card: only for
     *                            callers with the reset privilege
     *
     * @return array<string, array{configured: bool, exempt: bool, inGrace: bool, types: list<string>, lastEnrolment?: LastEnrolment|null, passkeys?: list<PasskeyCard>}>
     */
    public function usersStatus(array $userIds, bool $withEnrolment = false): array
    {
        $policy = $this->settings->getPolicy();
        $out = [];
        foreach ($userIds as $userId) {
            $out[$userId] = $this->summary($userId, $policy);
            if ($withEnrolment) {
                $out[$userId]['lastEnrolment'] = $this->lastEnrolment($userId);
                $out[$userId]['passkeys'] = $this->passkeyCards($userId);
            }
        }

        return $out;
    }

    /**
     * Lean status for lists (same values as status()): no per-method details, no emailSetupAllowed, no recovery
     * count; the user row is read only if the user has an e-mail method. "types" lists usable types only.
     *
     * @return array{configured: bool, exempt: bool, inGrace: bool, types: list<string>}
     */
    private function summary(string $userId, Policy $policy): array
    {
        $types = array_map(static fn (MethodRecord $m): string => $m->type, $this->usableMethods->list($userId));
        $inGrace = $policy === Policy::Required && $this->evaluator->peek($userId) === Requirement::GraceHint;

        return [
            'configured' => $this->usableMethods->configured($userId) !== [],
            'exempt' => $this->states->get($userId)->exempt,
            'inGrace' => $inGrace,
            'types' => array_values(array_unique($types)),
        ];
    }

    /**
     * @return LastEnrolment|null the most recently confirmed method
     */
    private function lastEnrolment(string $userId): ?array
    {
        $last = null;
        foreach ($this->methods->listConfirmed($userId) as $method) {
            if ($last === null || $method->confirmedAt > $last->confirmedAt) {
                $last = $method;
            }
        }

        return $last === null ? null : [
            'at' => $last->confirmedAt?->format(\DATE_ATOM),
            'via' => $last->confirmedVia,
            'ip' => $last->confirmedIp,
        ];
    }

    /**
     * Passkeys of all hosts for the admin user card (no credential data).
     *
     * @return list<PasskeyCard>
     */
    private function passkeyCards(string $userId): array
    {
        $methods = [];
        foreach ($this->methods->listConfirmed($userId) as $method) {
            $methods[$method->id] = $method;
        }
        $cards = [];
        foreach ($this->passkeys->listForUser($userId) as $passkey) {
            $method = $methods[$passkey->methodId] ?? null;
            if ($method === null) {
                continue;
            }
            $cards[] = [
                'name' => $method->name,
                'rpId' => $passkey->rpId,
                'createdAt' => $passkey->createdAt->format(\DATE_ATOM),
                'lastUsedAt' => $method->lastUsedAt?->format(\DATE_ATOM),
            ];
        }

        return $cards;
    }
}
