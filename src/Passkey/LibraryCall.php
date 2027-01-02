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

use lbuchs\WebAuthn\WebAuthnException;

/**
 * Runs a WebAuthn library call fail-closed. Library exceptions are mapped to a PasskeyException reason; PHP warnings
 * and notices on hostile input (undefined CBOR keys, truncated data) and any other error become a rejection instead
 * of a log entry or, in debug mode, a 500. Deprecations and silenced errors are left to PHP. No library message is
 * kept.
 *
 * @internal
 */
final class LibraryCall
{
    private function __construct()
    {
    }

    /**
     * @template T
     *
     * @param \Closure(): T $call
     *
     * @throws PasskeyException
     *
     * @return T
     */
    public static function run(\Closure $call): mixed
    {
        set_error_handler(self::handleError(...));
        try {
            return $call();
        } catch (PasskeyException $e) {
            throw $e;
        } catch (WebAuthnException $e) {
            throw $e->getCode() === WebAuthnException::USER_VERIFICATED
                ? PasskeyException::userVerification()
                : PasskeyException::signature();
        } catch (\Throwable) {
            throw PasskeyException::signature();
        } finally {
            restore_error_handler();
        }
    }

    /**
     * Error handler while the library runs (public for tests).
     *
     * @return bool false: not handled, PHP continues as usual (deprecations, silenced errors)
     *
     * @throws \ErrorException for every other reported error
     */
    public static function handleError(int $severity): bool
    {
        if (!(error_reporting() & $severity) || $severity === E_DEPRECATED || $severity === E_USER_DEPRECATED) {
            return false;
        }

        throw new \ErrorException('WebAuthn input rejected', 0, $severity);
    }
}
