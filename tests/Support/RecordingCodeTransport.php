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
namespace MuckiAdmin2FA\tests\Support;

use MuckiAdmin2FA\Email\CodeTransport;
use Symfony\Component\Mime\Email;

/**
 * Records the mails handed to the transport instead of sending them; throws $failure if set.
 */
final class RecordingCodeTransport implements CodeTransport
{
    /** @var list<Email> */
    public array $sent = [];

    public ?\Throwable $failure = null;

    public function send(Email $email): void
    {
        if ($this->failure !== null) {
            throw $this->failure;
        }
        $this->sent[] = $email;
    }
}
