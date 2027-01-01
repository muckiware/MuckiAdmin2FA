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
 * Outcome of CodeMailer::send. Everything except Sent means the user got no code.
 */
enum CodeMailResult: string
{
    case Sent = 'sent';
    case Disabled = 'disabled';
    case NoRecipient = 'no_recipient';
    case NoTemplate = 'no_template';
    case Failed = 'failed';
}
