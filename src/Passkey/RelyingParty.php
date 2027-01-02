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


use Symfony\Component\HttpFoundation\Request;

/**
 * WebAuthn relying party of an admin request: rp id = host, origin = https://host[:port].
 */
final readonly class RelyingParty
{
    private const DEFAULT_HTTPS_PORT = 443;

    public function __construct(
        public string $id,
        public string $origin,
    ) {
    }

    /**
     * @return self|null null unless the request is HTTPS (WebAuthn needs a secure context)
     */
    public static function fromRequest(Request $request): ?self
    {
        if (!$request->isSecure()) {
            return null;
        }
        $host = $request->getHost();
        if ($host === '') {
            return null;
        }
        $port = (int) $request->getPort();
        $origin = 'https://' . $host . ($port !== self::DEFAULT_HTTPS_PORT && $port > 0 ? ':' . $port : '');

        return new self($host, $origin);
    }
}
