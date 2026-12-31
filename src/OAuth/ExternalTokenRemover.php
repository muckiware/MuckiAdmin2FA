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

/**
 * Version adapter for the step the 6.7 core password grant performs before issuing tokens:
 * `Shopware\Core\Framework\Sso\UserService\UserService::removeExternalToken`. On 6.6 the service
 * does not exist (injected as null) and this is a no-op.
 */
final readonly class ExternalTokenRemover
{
    /**
     * @param object|null $userService Shopware\Core\Framework\Sso\UserService\UserService on 6.7, null on 6.6
     */
    public function __construct(private ?object $userService)
    {
    }

    public function remove(string $userId): void
    {
        if ($this->userService === null || !method_exists($this->userService, 'removeExternalToken')) {
            return;
        }

        $this->userService->removeExternalToken($userId);
    }
}
