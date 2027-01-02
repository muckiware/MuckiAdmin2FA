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
namespace MuckiAdmin2FA\Email;

/**
 * Derived state of a confirmed method (R26). Usable: may be offered and verified. AddressChanged: an e-mail method
 * whose address changed (or is missing) - neither usable nor configured, a new setup replaces it. Undecryptable: the
 * e-mail binding cannot be decrypted (APP_SECRET changed) - still configured, so the login keeps the challenge, but
 * never offered or verifiable (recovery code or reset, like TOTP with an undecryptable secret). OtherHost: a passkey
 * registered for another relying party (host) than the current request, or no HTTPS request at all (CLI) - still
 * configured, but it cannot be used here.
 */
enum MethodUsability
{
    case Usable;
    case AddressChanged;
    case Undecryptable;
    case OtherHost;

    public function isConfigured(): bool
    {
        return $this !== self::AddressChanged;
    }
}
