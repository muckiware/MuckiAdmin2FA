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

use MuckiAdmin2FA\Challenge\ChallengeService;
use MuckiAdmin2FA\Core\Defaults;
use MuckiAdmin2FA\Core\MethodType;
use MuckiAdmin2FA\Device\TrustedDeviceService;
use MuckiAdmin2FA\Persistence\MethodRecord;
use MuckiAdmin2FA\Persistence\MethodStorage;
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
        private MethodStorage $methods,
        private UserStateStorage $states,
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
     * @param list<string> $scopes
     */
    private function loginChallenge(string $userId, string $clientId, array $scopes): LoginDecision
    {
        $types = array_values(array_unique(array_map(
            static fn (MethodRecord $m): string => $m->type,
            $this->methods->listConfirmed($userId)
        )));
        $preferred = $this->states->get($userId)->preferredMethod;

        return LoginDecision::loginChallenge(
            $this->challenges->issue($userId, $clientId, $scopes, Defaults::PURPOSE_LOGIN),
            $types,
            in_array($preferred, $types, true) ? $preferred : null,
            $this->settings->getRememberDeviceDays(),
        );
    }

    /**
     * @param list<string> $scopes
     */
    private function setupChallenge(string $userId, string $clientId, array $scopes): LoginDecision
    {
        $offered = array_values(array_filter(
            array_map(static fn (MethodType $m): string => $m->value, $this->settings->getEnabledMethods()),
            static fn (string $type): bool => in_array($type, Defaults::IMPLEMENTED_METHODS, true)
        ));

        return LoginDecision::setupChallenge(
            $this->challenges->issue($userId, $clientId, $scopes, Defaults::PURPOSE_SETUP),
            // Never leave a user who must set up 2FA without anything to set up.
            $offered === [] ? Defaults::IMPLEMENTED_METHODS : $offered,
            $this->settings->getRememberDeviceDays(),
        );
    }
}
