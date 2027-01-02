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
namespace MuckiAdmin2FA\tests\Policy;

use MuckiAdmin2FA\Core\MethodType;
use MuckiAdmin2FA\Policy\SetupMethodOffer;
use MuckiAdmin2FA\Service\Settings;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class SetupMethodOfferTest extends TestCase
{
    /**
     * @param list<MethodType> $enabled
     */
    private function offer(array $enabled, bool $emailOnly): SetupMethodOffer
    {
        $settings = $this->createMock(Settings::class);
        $settings->method('getEnabledMethods')->willReturn($enabled);
        $settings->method('isEmailOnlyAllowed')->willReturn($emailOnly);

        return new SetupMethodOffer($settings);
    }

    /**
     * @param list<MethodType> $enabled
     * @param list<string> $expected
     */
    #[DataProvider('offerProvider')]
    public function testOffered(array $enabled, bool $emailOnly, array $expected): void
    {
        $offer = $this->offer($enabled, $emailOnly);

        static::assertSame($expected, $offer->offered());
        static::assertSame(in_array('email', $expected, true), $offer->offers(MethodType::Email));
        static::assertSame(in_array('totp', $expected, true), $offer->offers(MethodType::Totp));
        static::assertFalse($offer->offers(MethodType::Passkey));
    }

    /**
     * @return iterable<string, array{list<MethodType>, bool, list<string>}>
     */
    public static function offerProvider(): iterable
    {
        yield 'both, email only forbidden' => [[MethodType::Totp, MethodType::Email], false, ['totp']];
        yield 'both, email only allowed' => [[MethodType::Totp, MethodType::Email], true, ['totp', 'email']];
        yield 'email first, allowed' => [[MethodType::Email, MethodType::Totp], true, ['email', 'totp']];
        yield 'email only, allowed' => [[MethodType::Email], true, ['email']];
        yield 'email only, forbidden: totp fallback' => [[MethodType::Email], false, ['totp']];
        yield 'passkey only: never offered, totp fallback' => [[MethodType::Passkey], true, ['totp']];
        yield 'passkey with others: skipped' => [[MethodType::Passkey, MethodType::Email], true, ['email']];
        yield 'nothing enabled: totp fallback' => [[], true, ['totp']];
    }
}
