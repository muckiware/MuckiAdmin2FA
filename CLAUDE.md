# MuckiAdmin2FA — Claude context

Two-factor login (TOTP) for the Shopware 6 administration. Namespace `MuckiAdmin2FA\`, not `LightsOn\`.
Skeleton, completed in a later task.

- Package `muckiware/admin-2fa-plugin`, plugin class `MuckiAdmin2FA\MuckiAdmin2FA`, Shopware 6.6/6.7, PHP 8.3–8.5.
- Logging: every call passes `Defaults::DEFAULT_LOGGER_CONFIG` (`['muwa', 'admin2fa']`) as context; never log secrets, codes or tokens.
- Tests only via `ddev exec` (run `ddev mutagen sync` first); data providers are `static`.
  Unit: `phpunit -c phpunit.unit.xml` in the plugin dir; standard: `./vendor/bin/phpunit --configuration=custom/static-plugins/MuckiAdmin2FA` from the project root.
