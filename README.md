# MuckiAdmin2FA

Two-factor authentication (TOTP) for the Shopware 6 administration login. Works with Shopware 6.6 and 6.7, PHP 8.3 to 8.5.

> Skeleton, completed in a later task.

## Installation

```bash
composer require muckiware/admin-2fa-plugin
bin/console plugin:refresh
bin/console plugin:install --activate MuckiAdmin2FA
```

## Configuration

`policy` (off / optional / required), `gracePeriodDays`, `rememberDeviceDays`, `enabledMethods`.

## Tests

```bash
# unit
ddev exec "cd custom/static-plugins/MuckiAdmin2FA && /var/www/html/vendor/bin/phpunit -c phpunit.unit.xml"
# standard (integration)
ddev exec "./vendor/bin/phpunit --configuration=custom/static-plugins/MuckiAdmin2FA"
# static analysis
ddev exec "cd custom/static-plugins/MuckiAdmin2FA && /var/www/html/vendor/bin/phpstan analyse -c phpstan.neon"
```
