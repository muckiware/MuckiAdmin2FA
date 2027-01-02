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
namespace MuckiAdmin2FA\tests\Integration\Support;

use MuckiAdmin2FA\Email\CodeTransport;
use MuckiAdmin2FA\tests\Support\RecordingCodeTransport;

/**
 * In APP_ENV=test the code mail transport is a RecordingCodeTransport (src/Resources/config/services_test.xml), so
 * integration tests never deliver a mail, whether or not they call this helper. The helper returns that fake,
 * emptied for the current test, to inspect the mails handed to the transport.
 */
trait CodeTransportTestBehaviour
{
    private function recordingCodeTransport(): RecordingCodeTransport
    {
        $transport = static::getContainer()->get(CodeTransport::class);
        static::assertInstanceOf(
            RecordingCodeTransport::class,
            $transport,
            'services_test.xml must bind the recording code transport in APP_ENV=test'
        );
        $transport->sent = [];
        $transport->failure = null;

        return $transport;
    }
}
