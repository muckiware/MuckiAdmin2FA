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


use Symfony\Component\HttpFoundation\RequestStack;

/**
 * Relying party of the current main request (source: Symfony request only, see spec §3.9).
 */
final readonly class RelyingPartyResolver
{
    public function __construct(private RequestStack $requestStack)
    {
    }

    public function current(): ?RelyingParty
    {
        $request = $this->requestStack->getMainRequest();

        return $request === null ? null : RelyingParty::fromRequest($request);
    }
}
