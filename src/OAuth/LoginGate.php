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
namespace MuckiAdmin2FA\OAuth;

use MuckiAdmin2FA\Audit\AuditEvent;
use MuckiAdmin2FA\Audit\AuditLogger;
use MuckiAdmin2FA\Challenge\ChallengeService;
use MuckiAdmin2FA\Challenge\IssuedChallenge;
use MuckiAdmin2FA\Core\Defaults;
use MuckiAdmin2FA\Core\MethodType;
use MuckiAdmin2FA\Device\TrustedDeviceService;
use MuckiAdmin2FA\Email\EmailCodeService;
use MuckiAdmin2FA\Email\SendOutcome;
use MuckiAdmin2FA\Email\UsableMethods;
use MuckiAdmin2FA\Persistence\MethodRecord;
use MuckiAdmin2FA\Persistence\UserStateStorage;
use MuckiAdmin2FA\Policy\Requirement;
use MuckiAdmin2FA\Policy\RequirementEvaluator;
use MuckiAdmin2FA\Service\Settings;

/**
 * Decides, after the password was verified, whether tokens are issued or a second factor is required.
 * Free of League dependencies so that it can be unit-tested.
 */
final readonly class LoginGate
{
    public const SCOPE_USER_VERIFIED = 'user-verified';

    public function __construct(
        private RequirementEvaluator $evaluator,
        private TrustedDeviceService $devices,
        private ChallengeService $challenges,
        private Settings $settings,
        private UsableMethods $usableMethods,
        private UserStateStorage $states,
        private EmailCodeService $emailCodes,
        private AuditLogger $audit,
    ) {
    }

    /**
     * Must only be called after the password was verified: evaluating the requirement may start the grace period.
     *
     * @param list<string> $scopes
     * @param array{device: ?string, bearerUserId: ?string} $hints
     */
    public function decide(string $userId, string $clientId, array $scopes, array $hints): LoginDecision
    {
        // Password re-confirmation of an admin who already holds a (2FA-backed) token of the same user.
        // Deliberately also before SetupRequired: the profile's own 2FA setup needs this confirmation.
        if (in_array(self::SCOPE_USER_VERIFIED, $scopes, true) && $hints['bearerUserId'] === $userId) {
            return LoginDecision::token();
        }

        return match ($this->evaluator->evaluate($userId)) {
            Requirement::NotRequired, Requirement::GraceHint => LoginDecision::token(),
            Requirement::Challenge => $this->devices->isTrusted($userId, $hints['device'])
                ? LoginDecision::token()
                : $this->loginChallenge($userId, $clientId, $scopes),
            Requirement::SetupRequired => $this->setupChallenge($userId, $clientId, $scopes),
        };
    }

    /**
     * Method types a forced setup offers: enabled and implemented ones, e-mail only with allowEmailOnly (the user has
     * no other method yet). Never empty: without anything offerable TOTP is offered.
     *
     * @return list<string>
     */
    public function offeredSetupMethods(): array
    {
        $emailAllowed = $this->settings->isEmailOnlyAllowed();
        $offered = [];
        foreach ($this->settings->getEnabledMethods() as $method) {
            if (!in_array($method->value, Defaults::IMPLEMENTED_METHODS, true)) {
                continue;
            }
            if ($method === MethodType::Email && !$emailAllowed) {
                continue;
            }
            $offered[] = $method->value;
        }

        return $offered === [] ? [MethodType::Totp->value] : $offered;
    }

    /**
     * The code is mailed right away when e-mail is the user's only usable method.
     *
     * @param list<string> $scopes
     */
    private function loginChallenge(string $userId, string $clientId, array $scopes): LoginDecision
    {
        $types = array_values(array_unique(array_map(
            static fn (MethodRecord $m): string => $m->type,
            $this->usableMethods->list($userId)
        )));
        $preferred = $this->states->get($userId)->preferredMethod;
        $issued = $this->challenges->issue($userId, $clientId, $scopes, Defaults::PURPOSE_LOGIN);
        $decision = LoginDecision::loginChallenge(
            $issued,
            $types,
            in_array($preferred, $types, true) ? $preferred : null,
            $this->settings->getRememberDeviceDays(),
        );

        return $decision->withEmail(
            $this->emailHint($userId, $types),
            $types === [MethodType::Email->value] ? $this->autoSend($issued, $userId, $clientId) : null,
        );
    }

    /**
     * @param list<string> $scopes
     */
    private function setupChallenge(string $userId, string $clientId, array $scopes): LoginDecision
    {
        $offered = $this->offeredSetupMethods();
        $decision = LoginDecision::setupChallenge(
            $this->challenges->issue($userId, $clientId, $scopes, Defaults::PURPOSE_SETUP),
            $offered,
            $this->settings->getRememberDeviceDays(),
        );

        return $decision->withEmail($this->emailHint($userId, $offered), null);
    }

    /**
     * @param list<string> $types
     */
    private function emailHint(string $userId, array $types): ?string
    {
        return in_array(MethodType::Email->value, $types, true) ? $this->emailCodes->hint($userId) : null;
    }

    /**
     * EmailCodeService expects a resolved challenge: resolve the one just issued. A correct password never turns into
     * a 500 because of the e-mail side: any error is logged (user id + exception class only) and reported as a failed
     * send, so the user still gets the challenge (recovery code, resend).
     */
    private function autoSend(IssuedChallenge $issued, string $userId, string $clientId): SendOutcome
    {
        try {
            return $this->emailCodes->send($this->challenges->resolve($issued->token, $clientId));
        } catch (\Throwable $e) {
            $this->audit->log(AuditEvent::EmailCodeFailed, ['user' => $userId, 'reason' => $e::class]);

            // The per-user gap is kept after a failed send; 0 would mean "start a new login".
            return new SendOutcome(SendOutcome::FAILED, Defaults::EMAIL_RESEND_SECONDS, null);
        }
    }
}
