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


/**
 * A freshly signed ticket plus the raw WebAuthn challenge it carries.
 */
final readonly class IssuedTicket
{
    public function __construct(
        public string $ticket,
        public string $challenge,
    ) {
    }
}
