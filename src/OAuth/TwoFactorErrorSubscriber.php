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
namespace MuckiAdmin2FA\OAuth;


use League\OAuth2\Server\Exception\OAuthServerException;
use MuckiAdmin2FA\Core\Defaults;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpKernel\Event\ExceptionEvent;
use Symfony\Component\HttpKernel\KernelEvents;

/**
 * Renders the plugin's own OAuth errors (mucki_2fa_required, mucki_2fa_locked) on the token route as plain
 * OAuth error JSON: `{error, error_description, ...payload}` at top level, identical on 6.6 and 6.7.
 * The 6.6 ErrorResponseFactory drops the OAuth payload (only `errors`), so the challenge would never reach
 * the client. All other errors (invalid_grant, ...) stay rendered by the core.
 *
 * Priority 1: above the core ResponseExceptionListener (-1 in 6.6 and 6.7) and the Symfony ErrorListener
 * logger (0); setting the response stops propagation, so a regular 2FA challenge is not logged as an error.
 */
final class TwoFactorErrorSubscriber implements EventSubscriberInterface
{
    public const PRIORITY = 1;

    public static function getSubscribedEvents(): array
    {
        return [KernelEvents::EXCEPTION => [['onException', self::PRIORITY]]];
    }

    public function onException(ExceptionEvent $event): void
    {
        $exception = $event->getThrowable();
        if (!$exception instanceof OAuthServerException
            || !str_starts_with($exception->getErrorType(), Defaults::OAUTH_ERROR_PREFIX)
            || $event->getRequest()->attributes->get('_route') !== TokenResponseSubscriber::TOKEN_ROUTE
        ) {
            return;
        }

        $payload = $exception->getPayload();
        // league 8 adds a deprecated "message" copy of error_description; keep the body identical to league 9.
        if (($payload['message'] ?? null) === ($payload['error_description'] ?? null)) {
            unset($payload['message']);
        }

        // getHttpHeaders(): Content-Type, plus WWW-Authenticate only for invalid_client (never ours).
        $headers = $exception->getHttpHeaders();
        $retryAfter = $payload[TwoFactorLockedException::PAYLOAD_RETRY_AFTER] ?? null;
        if (is_int($retryAfter)) {
            $headers['Retry-After'] = (string) $retryAfter;
        }

        $event->setResponse(new JsonResponse($payload, $exception->getHttpStatusCode(), $headers));
    }
}
