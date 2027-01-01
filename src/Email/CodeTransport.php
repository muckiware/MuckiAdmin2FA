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
 * Synchronous hand-over of a finished mail to the shop's mail transport (seam for tests).
 */
interface CodeTransport
{
    /**
     * @throws \Throwable on any transport error
     */
    public function send(Email $email): void;
}
