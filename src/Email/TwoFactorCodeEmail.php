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

use Symfony\Component\Mime\Email;

/**
 * Marker type of the login code mail. Extends the Symfony Email directly (not the Shopware Mail), so the core
 * MailerTransportDecorator passes it through unchanged, and CodeMailFailureSubscriber recognises it in
 * FailedMessageEvent without a header that would reach the recipient.
 */
final class TwoFactorCodeEmail extends Email
{
}
