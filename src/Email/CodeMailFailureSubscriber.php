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

use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\Mailer\Event\FailedMessageEvent;

/**
 * Keeps failed code mails out of the core mail log: the core FailedMessageSubscriber (priority 0) writes the raw
 * message (6.6, with code and address) or the recipients (6.7) into log_entry. For TwoFactorCodeEmail only, the
 * event is stopped before it; CodeMailer logs the failure itself (user id and exception class). Other mails are
 * left alone.
 */
final class CodeMailFailureSubscriber implements EventSubscriberInterface
{
    public const PRIORITY = 100;

    public static function getSubscribedEvents(): array
    {
        return [FailedMessageEvent::class => ['onFailedMessage', self::PRIORITY]];
    }

    public function onFailedMessage(FailedMessageEvent $event): void
    {
        if ($event->getMessage() instanceof TwoFactorCodeEmail) {
            $event->stopPropagation();
        }
    }
}
