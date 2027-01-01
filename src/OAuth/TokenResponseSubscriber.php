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


use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\KernelEvents;

/**
 * Adds the TokenResponseExtras to the JSON body of a successful token response (route api.oauth.token, 200).
 * The extras are cleared on every main response, so that values of a failed request never reach the next one.
 */
final readonly class TokenResponseSubscriber implements EventSubscriberInterface
{
    public const TOKEN_ROUTE = 'api.oauth.token';

    public function __construct(private TokenResponseExtras $extras)
    {
    }

    public static function getSubscribedEvents(): array
    {
        return [KernelEvents::RESPONSE => 'onResponse'];
    }

    public function onResponse(ResponseEvent $event): void
    {
        if (!$event->isMainRequest()) {
            return;
        }

        $extras = $this->extras->all();
        $this->extras->reset();
        $response = $event->getResponse();
        if ($extras === []
            || $response->getStatusCode() !== Response::HTTP_OK
            || $event->getRequest()->attributes->get('_route') !== self::TOKEN_ROUTE
        ) {
            return;
        }

        $this->merge($response, $extras);
    }

    /**
     * @param array<string, mixed> $extras
     */
    private function merge(Response $response, array $extras): void
    {
        try {
            $data = json_decode((string) $response->getContent(), true, 512, \JSON_THROW_ON_ERROR);
            if (!is_array($data)) {
                return;
            }

            $response->setContent(json_encode(array_merge($data, $extras), \JSON_THROW_ON_ERROR));
        } catch (\JsonException) {
            // Not a JSON token response: leave it untouched.
        }
    }
}
