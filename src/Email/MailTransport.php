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

use Symfony\Component\Mailer\Transport\TransportInterface;
use Symfony\Component\Mime\Email;

/**
 * Sends through the service "mailer.transports" (the transports the core MailerTransportLoader builds, with the
 * event dispatcher), bypassing the Mailer and its async message bus: no worker runs on the login page. Transport
 * errors are thrown; Symfony fires FailedMessageEvent before that (see CodeMailFailureSubscriber).
 *
 * The transports come in as a service closure and are built only on send: building them throws for a broken mail
 * configuration (invalid core.mailerSettings.emailAgent, broken MAILER_DSN), and that must fail the send (CodeMailer
 * returns Failed), never the construction of the login services that depend on the mailer.
 */
final readonly class MailTransport implements CodeTransport
{
    /**
     * @param \Closure(): TransportInterface $transports
     */
    public function __construct(private \Closure $transports)
    {
    }

    public function send(Email $email): void
    {
        ($this->transports)()->send($email);
    }
}
