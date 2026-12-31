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


use MuckiAdmin2FA\Core\Defaults;
use Symfony\Contracts\Service\ResetInterface;

/**
 * Request-scoped holder for the values that only the successful mucki_2fa token response carries
 * (device token, recovery codes). They never go into a log; TokenResponseSubscriber hands them out once.
 */
final class TokenResponseExtras implements ResetInterface
{
    private ?string $deviceToken = null;

    /** @var list<string>|null */
    private ?array $recoveryCodes = null;

    public function setDeviceToken(string $t): void
    {
        $this->deviceToken = $t;
    }

    /**
     * @param list<string> $c
     */
    public function setRecoveryCodes(array $c): void
    {
        $this->recoveryCodes = $c;
    }

    /**
     * @return array<string, mixed> only the values that are set
     */
    public function all(): array
    {
        $all = [];
        if ($this->deviceToken !== null) {
            $all[Defaults::RESPONSE_DEVICE] = $this->deviceToken;
        }
        if ($this->recoveryCodes !== null) {
            $all[Defaults::RESPONSE_RECOVERY_CODES] = $this->recoveryCodes;
        }

        return $all;
    }

    public function reset(): void
    {
        $this->deviceToken = null;
        $this->recoveryCodes = null;
    }
}
