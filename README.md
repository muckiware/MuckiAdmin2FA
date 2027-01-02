# MuckiAdmin2FA
[![Shopware](https://img.shields.io/badge/Shopware-6.6%20%7C%206.7-189eff.svg)](https://www.shopware.com/)
[![PHP](https://img.shields.io/badge/PHP-8.3%20%7C%208.4%20%7C%208.5-777bb4.svg)](https://www.php.net/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

Two-factor authentication for the Shopware 6 administration login (authenticator app / TOTP, code by e-mail,
recovery codes, "remember this device", emergency reset). The second factor is enforced on the server: without it the
OAuth token endpoint issues no access token.

[Deutsch](#deutsch) · [English](#english)

---

<a id="english"></a>
## English

### Requirements
- Shopware 6.6 (PHP 8.3, 8.4) or 6.7 (PHP 8.3, 8.4, 8.5)
- `ext-sodium`
- Administration UI: `shopware/administration` (6.6/6.7) or `muckiware/master` (6.7). Both are only *suggested*:
  without an administration the server-side protection stays fully active, only the UI is missing.

### Installation
```bash
composer require muckiware/admin-2fa-plugin
bin/console plugin:refresh
bin/console plugin:install --activate MuckiAdmin2FA
bin/console cache:clear
```
As a static plugin (`custom/static-plugins/MuckiAdmin2FA`) add a path repository for `custom/static-plugins/*`
to the project `composer.json` and run `composer require muckiware/admin-2fa-plugin:@dev`. The dependencies
(`spomky-labs/otphp`, `bacon/bacon-qr-code`, `paragonie/constant_time_encoding`) are installed on project level.

Installing changes nothing for existing admins: the default policy is `optional`.

### Configuration
Settings → Extensions → My extensions → Mucki Admin 2FA → Configure

| Key (`MuckiAdmin2FA.config.`) | Default | Meaning |
|---|---|---|
| `policy` | `optional` | `off`: the plugin does not interfere, configured methods are kept. `optional`: admins can set up 2FA in their profile; users without 2FA see a hint once per session. `required`: 2FA is mandatory after a grace period. |
| `gracePeriodDays` | `7` | Only for `required`. Starts per user with the first login after the policy became `required` and is **never** restarted (not by switching the policy, not by a reset). After it, the login leads through the setup. |
| `rememberDeviceDays` | `30` | "Remember this device" for N days. `0` = off, **also for devices remembered earlier** (they ask for the second factor again). A shorter value shortens existing devices too (age counted from when the device was remembered). |
| `enabledMethods` | `["totp","email"]` | Methods that can be set up (`totp` = authenticator app, `email` = code by e-mail). Removing a method only prevents new setups, configured methods keep working. If nothing is offerable in a forced setup, the authenticator app is offered. **Shops updated from 0.1.x keep `["totp"]`: enable "Code by e-mail" here to offer the e-mail method.** |
| `allowEmailOnly` | `false` | Allow e-mail as the first and only method (see "Code by e-mail"). Off: only users who already have another usable method can add the e-mail code, and the forced setup at login does not offer it. |
| `notifyOnEnrolment` | `true` | Mail to the user whenever a second factor method is set up for their account (see "Notification about new methods"). Off only stops the mail; the audit data and the log line are written in any case. |

### Notification about new methods
Whoever knows a user's password can set up their own authenticator app for that user during the forced setup at
login (user without a method, grace period over or after a reset). That cannot be prevented without a second
channel, so it is made visible instead. Every newly confirmed method (setup at login **and** in the profile):
- is stored with date, client IP (`Request::getClientIp()`, respects the trusted proxies of the shop), browser
  (user agent, cut to 255 characters) and the path (`login_setup` / `profile`);
- is logged as `method_enrolled` (user id, method, path, IP);
- is mailed to the user (mail template "Mucki Admin 2FA: New two-factor method set up", technical name
  `mucki_admin_2fa.method_enrolled`, German and English, editable under Settings → Email templates). Language:
  the user's admin language, otherwise the system language. Sender: the shop name and `core.basicInformation.email`.
  The mail contains no secret or code and says: "This wasn't you? Contact your administrator immediately and
  change your password." It is handed to the mailer after the login tokens were issued. Shopware routes
  `SendEmailMessage` to the `async` transport by default, so the mail is queued and sent by the message worker;
  `enrolment_mail_sent` therefore means "handed over / queued", not "delivered" (delivery errors show up only in the
  worker). A failing hand-over never breaks the login (logged as `enrolment_mail_failed` with the user id only).
  Users without an e-mail address are skipped.
- is shown in the profile per method ("Set up on … via … from IP …") and, for users with the privilege
  `mucki_admin_2fa.reset`, in the 2FA card of the user detail ("Last set up: …").

**GDPR:** IP address and user agent are personal data. They are stored for the security audit of the account
(legitimate interest, Art. 6 (1) f GDPR) and deleted together with the method (removal, reset) or the user.
The IP also appears in the plugin log (`method_enrolled`, `method_added`, `factor_succeeded`) and in the notification mail, i.e. in
the message queue until the worker sent it and in the user's mailbox; these copies are not deleted with the method.
Log retention: with MuckiLog the file `var/log/admin2fa.muwa.log` rotates by size only (MuckiLog settings
"max file size" / "max backup index"), there is no time-based deletion; without MuckiLog the shop's Monolog
configuration applies (Shopware default: daily files, 14 kept, `shopware.logger.file_rotation_count`). Align both with
your deletion concept and mention this in your privacy notice for administration users.

### Login flow
1. User name and password as before (`grant_type=password`).
2. If 2FA applies, the token endpoint answers `401` with `error: "mucki_2fa_required"`, a challenge (valid
   300 s, at most 5 attempts, single use) and the usable methods. The administration shows the second step:
   6-digit code from the authenticator app (30 s, ±1 time step, a time step cannot be reused) or a code by e-mail
   ("Send code"), alternatively a recovery code, plus "Remember this device for N days".
3. `grant_type=mucki_2fa` exchanges challenge + code for the tokens. Refresh tokens work as before
   (no second factor on refresh).
4. Policy `required` and grace period over: the login runs the setup (QR code + secret, confirmation code) with
   the challenge as authorisation, then shows the 10 recovery codes once and logs in.

Profile → tab "Two-factor authentication": add/remove authenticator apps and the e-mail code, regenerate recovery
codes, list and revoke remembered devices. Adding/removing methods and regenerating recovery codes ask for the password (core verify
modal); revoking a remembered device does not.

Password re-confirmation (`scope=user-verified`, e.g. the verify modal) needs only the password if a valid bearer
token **of the same user** is sent along – the admin already passed 2FA. Without it the normal two-step flow applies.

### Code by e-mail
The user gets a 6-digit code at their admin e-mail address (`user.email`; no other target address can be chosen).
- **Setup:** in the profile ("Add e-mail code", password confirmation, code to the current address, enter it) or –
  only with `allowEmailOnly` – in the forced setup at login. Confirming the code proves the address belongs to the
  user. At most one e-mail method per user; the first confirmed method creates the recovery codes, the enrolment
  notification (see above) applies as well.
- **Login:** the user selects "Code by e-mail" and clicks "Send code". If e-mail is the user's only usable method,
  the code is sent right away with the `401` (no click needed).
- **`allowEmailOnly` (default off) and the weakness of e-mail:** whoever controls the mailbox can also reset the
  admin password (Shopware sends the password reset to the same address) and thus holds both factors. Therefore, by
  default, e-mail can only be added as an *additional* method (the user already has a usable authenticator app),
  and the forced setup does not offer it. Switch it on only if you accept that trade-off. Switching it off locks
  nobody out: existing e-mail methods stay valid, and removing the other methods so that only e-mail remains is
  still allowed.
- **Instant delivery:** the plugin renders the code mail itself (mail template "Mucki Admin 2FA: Sign-in code by e-mail",
  technical name `mucki_admin_2fa.email_code`, de/en, user's admin language, otherwise the system language) and
  hands it **directly to the shop's mail transport** (`mailer.transports`, i.e. the SMTP/mailer settings of the shop),
  bypassing the message queue: the code arrives even if no message worker runs. Sender as in the core
  (`core.basicInformation.email`, otherwise `core.mailerSettings.senderAddress`). If delivery is disabled
  (`core.mailerSettings.disableDelivery`, `core.staging`), no sender is configured or the transport fails, the user
  sees "The code could not be sent" and can use another method or a recovery code; nothing is swallowed silently.
- **No BCC:** code mails are never copied to `core.mailerSettings.deliveryAddress` (that address would receive valid
  login codes).
- **Failure log guard:** when a send fails, Symfony fires `FailedMessageEvent` and the core `FailedMessageSubscriber`
  would write the message (6.6: the raw mail with code and address; 6.7: the recipients) into `log_entry`. For the
  plugin's code mails **only**, the plugin stops that event before the core subscriber and logs `email_code_failed`
  with user id and exception class. All other mails of the shop are logged as before.
- **Limits:** a code is valid 600 s, but never longer than its challenge (login challenges live 300 s); a new code
  replaces the previous one. Resend after 60 s, at most 5 mails per challenge (then start a new login), and per user
  at most one mail per 60 s and 10 mails per sliding hour across all challenges (otherwise repeated logins could flood
  the mailbox). A failed send counts for the 60 s gap only, not for the 5/10. Checking the code uses the normal
  limits (5 attempts per challenge, lockout).
- **Address change:** the method stores the (encrypted) fingerprint of the address it was confirmed for. As soon as
  `user.email` differs – however it was changed (administration, API, SQL) – the method is unusable: it is not
  offered at login, does not count as configured, and the profile shows "disabled – address changed" with "Confirm
  again" (new code to the new address). If the address is changed through the DAL (administration, API, CLI), the
  **old** address gets a notice (mail template `mucki_admin_2fa.email_changed`, de/en, core `MailService`, i.e. queued)
  and `email_method_invalidated` is logged; no notice if the method was already unusable or the address is changed
  back. If e-mail was the last usable method, the policy applies at the next login (with `required`: setup).
- **Existing shops:** shops updated from 0.1.x keep the stored `enabledMethods` `["totp"]`. E-mail stays off until
  the operator enables "Code by e-mail" in the enabled methods; no update step adds it.

### Service accounts and scripts
Scripts, CI or tools that log in with user name and password (`grant_type=password`) break as soon as 2FA applies
to that user. Options:
- switch them to an **integration** (`client_credentials`) – integrations are never asked for a second factor, or
- mark the user as **service account** (user detail → card "Two-factor authentication" → "Exempt as service
  account", privilege `mucki_admin_2fa.exempt`; setting and removing are confirmed with your password).

> **Warning:** an exempted user logs in with the password only, even if methods are configured. Use it only for
> service accounts with a strong password. Users cannot exempt themselves; only an admin can exempt an admin.

### Emergency reset
- **UI:** user detail → "Reset 2FA" (privilege `mucki_admin_2fa.reset`, confirmed with your password in the verify modal). Not for yourself; only an admin can
  reset an admin.
- **CLI:** `bin/console mucki:admin-2fa:reset <username>`

A reset deletes all methods (also unconfirmed ones), recovery codes, remembered devices and open challenges and
lifts a login lock. The grace period start is kept: with `required` and an expired grace period the user must set
up 2FA again at the next login – a reset never opens a password-only window.

`bin/console mucki:admin-2fa:status [<username>]` shows a table per user: user name, admin, 2FA state, number of methods, exempt, end of the grace period.

### Last resort
With policy `required` and an expired grace period, the reset alone does not help if the setup cannot be completed in
the UI (e.g. the admin artefacts are missing from the build, a broken build, or a headless project without
administration): the next login demands the setup again. Then, on the shell:
- `bin/console system:config:set MuckiAdmin2FA.config.policy optional` (or `off`), then `bin/console cache:clear`, or
- `bin/console plugin:deactivate MuckiAdmin2FA` and `bin/console cache:clear` (the core `password` grant applies again).

Plan for this: keep **at least two admins with 2FA** or make sure someone has shell access. Without both there is no
way out of a locked-out administration.

### Permissions (ACL)
Role group "Two-factor authentication" under *additional permissions*:
- `mucki_admin_2fa.reset` – reset the 2FA of other users
- `mucki_admin_2fa.exempt` – set/remove the service account flag

Both depend on `users_and_permissions.viewer` (the actions live in the user detail; the core adds the dependency
when the role is saved). The status badges in the user listing need `user:read`.

### Admin API
All routes below `/api/_action/mucki-admin-2fa/`:
- `me` (GET status, POST `totp`, POST `totp/{id}/confirm`, POST `email`, POST `email/{id}/resend`,
  POST `email/{id}/confirm`, DELETE `methods/{id}`, POST `recovery-codes`, GET `devices`, DELETE `devices/{id}`) –
  own account; changes need a `user-verified` token. `POST email` → `{methodId, emailHint, resendIn}` (sends the code),
  `email/{id}/resend` → `{resendIn}`, `email/{id}/confirm` `{code}` → `{recoveryCodes}` (filled for the first method).
- `users/status?ids[]=…` (GET, `user:read`) – response `{"users": {"<userId>": {"configured": bool, "exempt": bool, "inGrace": bool, "types": ["totp", "email"]}}}`
  (`types` = usable method types)
  (max. 100 ids per request). Callers with `mucki_admin_2fa.reset` additionally get `"lastEnrolment": {"at", "via", "ip"} | null`
  (IP of other admins, therefore only with that privilege; otherwise the key is missing).
- `me` (GET) lists `confirmedAt`, `confirmedVia`, `confirmedIp` and `usable` per method (an e-mail method whose
  address changed is `usable: false`), `emailHint` (masked current address) for e-mail methods, and
  `emailSetupAllowed` (the profile may offer "Add e-mail code"). `configured` counts usable methods only.
- `users/{id}/reset` (POST, `mucki_admin_2fa.reset`), `users/{id}/exempt` (POST `{"exempt": bool}`, `mucki_admin_2fa.exempt`) – both additionally need a `user-verified` token (else `403 MUCKI_ADMIN_2FA__USER_VERIFICATION_REQUIRED`); the CLI commands do not.
- `challenge/totp` (POST, no auth, only with a valid setup challenge) – setup during a forced login.
- `challenge/email` (POST `{challenge}`, no auth, the challenge is the permission) – sends an e-mail code: for a
  login challenge only if the user has a usable e-mail method, for a setup challenge only if the forced setup offers
  e-mail (creates the pending method). Answers `200 {"resend_in": int, "email_hint": string}`; it reserves no
  attempt, the code is checked by `grant_type=mucki_2fa` with `method=email`.
- E-mail errors (Shopware error format, `errors[0].code`): `429 MUCKI_ADMIN_2FA__EMAIL_THROTTLED` with
  `errors[0].meta.retry_after` (seconds; `0` = the challenge is exhausted, start a new login; no `Retry-After`
  header), `503 MUCKI_ADMIN_2FA__EMAIL_FAILED` (reason never revealed), `403 MUCKI_ADMIN_2FA__METHOD_NOT_ALLOWED`
  (the operator does not allow this setup: `enabledMethods`, `allowEmailOnly`). An unusable challenge gives
  `401 MUCKI_ADMIN_2FA__CHALLENGE_<REASON>` like `challenge/totp`.
- `401 mucki_2fa_required` payload additionally carries `email_hint` (masked address if e-mail is among `methods`,
  else `null`) and, after an automatic send, `email_sent` (bool), `email_resend_in` (seconds) and, if not sent,
  `email_error` (`throttled` | `send_failed`; `send_failed` also covers disabled delivery: `disableDelivery`,
  `core.staging`, no sender).

### Lockout and rate limits
- Per challenge: 5 attempts, then the challenge is void.
- Per user: 10 failed second factors within a **fixed** 15-minute window lock the second step for 15 minutes
  (`429`, `error: "mucki_2fa_locked"`, `retry_after`). Because the window is fixed, up to ~18 attempts are possible
  around a window boundary.
- The core OAuth rate limiter still limits wrong passwords. A correct password that ends in a challenge resets it,
  like the core does after a successful login.
- E-mail codes: resend after 60 s, 5 mails per challenge, per user 60 s gap and 10 mails per sliding hour (see "Code
  by e-mail").
- **Residual risk:** assumptions: the attacker knows the password, the limit is 10 failures per fixed 15-minute
  window (96 windows = 960 attempts per day) and 3 codes are valid at any time (±1 step) out of 10⁶. Chance per
  attempt p = 3/10⁶; chance of at least one hit after n attempts = 1 − (1 − p)ⁿ → ≈ 0.3 % per day (n = 960),
  ≈ 2 % per week, ≈ 8 % per 30 days. The real user is locked out during such an attack; repeated
  `user_locked_out` warnings in the log are an alarm sign. Change a leaked password immediately.

### Logging
Uses the default `logger` service. With [MuckiLogPlugin](https://github.com/muckiware/MuckiLogPlugin) the entries go
to `var/log/admin2fa.muwa.log` (visible in the MuckiLog log viewer). If MuckiLog is installed but deactivated,
nothing is logged (MuckiLog behaviour). Without MuckiLog the entries land in the standard log.
Never logged: secrets, codes, device/challenge/recovery tokens, passwords, e-mail addresses. E-mail events:
`email_code_sent` (info), `email_code_throttled`, `email_delivery_disabled` (warning), `email_code_failed`,
`email_change_mail_failed` (error), `email_method_invalidated` (info).

### Limits and known residual risks
- **Not covered:** SSO logins (6.7 `Framework/Sso`), external identity providers (e.g.
  `heptacom_admin_open_auth_one_time_token`) and integrations (`client_credentials`). Their identity provider is
  responsible for MFA. The 6.7 SSO user detail page has no 2FA card.
- **Authorization code flow** (6.7, e.g. MCP/public clients): covered indirectly. Approving a request
  (`/api/oauth/authorize`) needs a valid admin token, which only exists after a login with the second factor.
- **`APP_SECRET`:** the TOTP secrets and the address binding of e-mail methods are encrypted (sodium secretbox)
  with a key derived from `APP_SECRET`. If `APP_SECRET` changes, they can no longer be decrypted: affected users log
  in with a recovery code or need a reset (UI/CLI). Such a method still counts as configured, so the login keeps
  asking for the second factor (it never falls back to a setup with the password alone); an e-mail-only user then
  gets a challenge with an empty `methods` list and the login step asks for a recovery code.
- **Other plugins replacing the `password` grant:** the plugin replaces the core grant in a `kernel.request`
  subscriber with priority 127 (right after the core at 128). A third-party plugin that registers its own
  `password` grant with a priority **below 127** would replace ours and switch the 2FA off.
- **Without administration** (`shopware/administration`/`muckiware/master` missing) the protection is active,
  only the UI is missing.
- **6.8:** the routes are imported via `routes.xml` (XML route import is deprecated in 6.7); must be switched to
  PHP route config before Shopware 6.8.
- The reset does not revoke existing sessions/refresh tokens.
- **E-mail as second factor** is weaker than an authenticator app: the mailbox is also the password-reset channel
  (hence `allowEmailOnly` off by default). The address change notice is best effort (DAL writes only).

### Build and release
The administration code exists once, the release needs **two** artefacts in `src/Resources/public/administration/`
(the folder is gitignored):
1. **Vite** (6.7 + `muckiware/master`): `.vite/entrypoints.json`, `.vite/manifest.json`, `assets/mucki-admin2-f-a-<hash>.js|css` – build in a 6.7 shop.
2. **Webpack** (6.6): `js/mucki-admin2-f-a.js`, `css/mucki-admin2-f-a.css` – build in a 6.6 shop.

Order: **first Vite, then Webpack.** The Vite build empties the folder (`emptyOutDir`), Webpack leaves `.vite/` and
`assets/` alone. On the login page Shopware loads no plugin bundles; the plugin's login loader
(`views/administration/index.html.twig`) loads the matching artefact itself.

#### Release
1. Bump `version` in `composer.json` and add a `### [X.Y.Z]` section to `CHANGELOG.md`, merge to `main`.
2. Push the tag: `git tag vX.Y.Z && git push origin vX.Y.Z` (the tag must equal `v` + the `composer.json` version).
3. `.github/workflows/release.yml` builds both admin artefacts plugin-only (Vite in a 6.7 shop, Webpack in a 6.6 shop),
   packs `git archive` of the tag plus both artefacts into `MuckiAdmin2FA-vX.Y.Z.zip`, verifies it
   (`tests/Artifacts/release-archive-test.sh`) and attaches the ZIP and its `.sha256` to the GitHub release (created with
   the CHANGELOG section as notes if missing). A failed run can be repeated via "Run workflow" with the tag.
   Pull requests that change the workflow run it as a dry run (ZIP only as workflow artifact, no release).

The ZIP is meant for manual installation (upload in the Shopware administration or unpacking into `custom/plugins`).
It ships a **mini `vendor/`** with only the libraries neither Shopware 6.6 nor 6.7 brings: `spomky-labs/otphp`,
`bacon/bacon-qr-code`, `dasprid/enum`, `paragonie/constant_time_encoding` (everything both Shopware versions ship, such as
`psr/clock` or `symfony/deprecation-contracts`, is left to the shop). Its autoloader is appended, so the project's
autoloader takes precedence when the project has one of these libraries itself. Composer installs (path/VCS repository)
need no `vendor/` in the plugin: Composer installs the dependencies on project level, and the plugin loads its
`vendor/autoload.php` only if it exists. They also contain no built administration: build it on the project
(`bin/build-administration.sh`), as with other plugins. A Packagist update step is not part of the workflow yet (possible
extension, see the Packagist job of MuckiSafeAgentPlugin).

### Tests (development)
```bash
# unit
ddev exec "cd custom/static-plugins/MuckiAdmin2FA && /var/www/html/vendor/bin/phpunit -c phpunit.unit.xml"
# standard run (integration, needs the test database)
ddev exec "./vendor/bin/phpunit --configuration=custom/static-plugins/MuckiAdmin2FA"
# static analysis
ddev exec "cd custom/static-plugins/MuckiAdmin2FA && /var/www/html/vendor/bin/phpstan analyse -c phpstan.neon"
```
`phpunit.xml` forces a test-only `APP_SECRET` of 64 characters: the HS256 JWT signer of the token endpoint needs at
least 256 bit, short project secrets make the integration tests fail. CI sets the same kind of dummy value.

---

<a id="deutsch"></a>
## Deutsch

### Voraussetzungen
- Shopware 6.6 (PHP 8.3, 8.4) oder 6.7 (PHP 8.3, 8.4, 8.5)
- `ext-sodium`
- Admin-Oberfläche: `shopware/administration` (6.6/6.7) oder `muckiware/master` (6.7). Beide sind nur *empfohlen*:
  Ohne Administration bleibt der serverseitige Schutz aktiv, es fehlt nur die Oberfläche.

### Installation
```bash
composer require muckiware/admin-2fa-plugin
bin/console plugin:refresh
bin/console plugin:install --activate MuckiAdmin2FA
bin/console cache:clear
```
Als Static-Plugin (`custom/static-plugins/MuckiAdmin2FA`): Path-Repository für `custom/static-plugins/*` in die
`composer.json` des Projekts und `composer require muckiware/admin-2fa-plugin:@dev`. Die Abhängigkeiten
(`spomky-labs/otphp`, `bacon/bacon-qr-code`, `paragonie/constant_time_encoding`) landen auf Projektebene.

Die Installation ändert für bestehende Admins nichts: Die Standard-Richtlinie ist `optional`.

### Konfiguration
Einstellungen → Erweiterungen → Meine Erweiterungen → Mucki Admin 2FA → Konfigurieren

| Key (`MuckiAdmin2FA.config.`) | Default | Bedeutung |
|---|---|---|
| `policy` | `optional` | `off`: Das Plugin greift nicht ein, eingerichtete Methoden bleiben gespeichert. `optional`: Admins können 2FA im Profil einrichten; ohne 2FA erscheint einmal pro Sitzung ein Hinweis. `required`: 2FA ist nach einer Frist Pflicht. |
| `gracePeriodDays` | `7` | Nur bei `required`. Läuft je User ab dem ersten Login nach Aktivierung der Pflicht und wird **nie** neu gestartet (auch nicht durch Umschalten oder Reset). Danach führt der Login durch die Einrichtung. |
| `rememberDeviceDays` | `30` | „Gerät merken“ für N Tage. `0` = aus, **auch für früher gemerkte Geräte** (sie verlangen wieder den zweiten Faktor). Ein kürzerer Wert verkürzt auch bestehende Geräte (Alter ab dem Zeitpunkt des Merkens). |
| `enabledMethods` | `["totp","email"]` | Einrichtbare Methoden (`totp` = Authenticator-App, `email` = Code per E-Mail). Entfernen verhindert nur neue Einrichtungen, eingerichtete Methoden gelten weiter. Bleibt für eine Pflicht-Einrichtung nichts übrig, wird die Authenticator-App angeboten. **Von 0.1.x aktualisierte Shops behalten `["totp"]`: Für die E-Mail-Methode hier „Code per E-Mail“ aktivieren.** |
| `allowEmailOnly` | `false` | E-Mail als erste und einzige Methode erlauben (siehe „Code per E-Mail“). Aus: Den E-Mail-Code können nur User hinzufügen, die schon eine andere nutzbare Methode haben, und die Pflicht-Einrichtung beim Login bietet ihn nicht an. |
| `notifyOnEnrolment` | `true` | Mail an den User, sobald für sein Konto eine Zwei-Faktor-Methode eingerichtet wird (siehe „Benachrichtigung über neue Methoden“). Aus schaltet nur die Mail ab; Audit-Daten und Log-Zeile werden immer geschrieben. |

### Benachrichtigung über neue Methoden
Wer das Passwort eines Users kennt, kann bei der Pflicht-Einrichtung im Login (User ohne Methode, Frist abgelaufen
oder nach einem Reset) eine eigene Authenticator-App für ihn einrichten. Ohne zweiten Kanal lässt sich das nicht
verhindern, deshalb wird es sichtbar gemacht. Jede neu bestätigte Methode (Einrichtung beim Login **und** im Profil):
- wird mit Datum, Client-IP (`Request::getClientIp()`, berücksichtigt die Trusted Proxies des Shops), Browser
  (User-Agent, auf 255 Zeichen gekürzt) und Weg (`login_setup` / `profile`) gespeichert;
- wird als `method_enrolled` geloggt (User-ID, Methode, Weg, IP);
- wird dem User per Mail gemeldet (Mail-Vorlage „Mucki Admin 2FA: Neue Zwei-Faktor-Methode eingerichtet“,
  technischer Name `mucki_admin_2fa.method_enrolled`, Deutsch und Englisch, änderbar unter Einstellungen →
  E-Mail-Templates). Sprache: die Admin-Sprache des Users, sonst die Systemsprache. Absender: Shopname und
  `core.basicInformation.email`. Die Mail enthält kein Secret und keinen Code und sagt: „Warst Du das nicht? Dann
  wende Dich sofort an Deinen Administrator und ändere Dein Passwort.“ Sie wird erst nach der Token-Ausgabe an den
  Mailer übergeben. Shopware routet `SendEmailMessage` per Default auf den Transport `async`, die Mail wird also
  eingereiht und vom Message-Worker verschickt; `enrolment_mail_sent` heißt deshalb „übergeben bzw. eingereiht“, nicht
  „zugestellt“ (Zustellfehler sieht nur der Worker). Ein Fehler bei der Übergabe bricht den Login nie ab (geloggt als
  `enrolment_mail_failed`, nur mit User-ID). User ohne E-Mail-Adresse werden übersprungen.
- erscheint im Profil je Methode („Eingerichtet am … über … von IP …“) und für User mit dem Recht
  `mucki_admin_2fa.reset` in der 2FA-Karte der Benutzerdetails („Zuletzt eingerichtet: …“).

**DSGVO:** IP-Adresse und User-Agent sind personenbezogene Daten. Sie werden für das Sicherheits-Audit des Kontos
gespeichert (berechtigtes Interesse, Art. 6 Abs. 1 lit. f DSGVO) und mit der Methode (Entfernen, Reset) bzw. dem
User gelöscht. Die IP steht außerdem im Plugin-Log (`method_enrolled`, `method_added`, `factor_succeeded`) und in der
Benachrichtigungs-Mail, also bis zum Versand in der Message-Queue und danach im Postfach des Users; diese Kopien werden
nicht mit der Methode gelöscht. Log-Aufbewahrung: Mit MuckiLog rotiert `var/log/admin2fa.muwa.log` nur nach Größe
(MuckiLog-Einstellungen „max file size“ / „max backup index“), eine zeitbasierte Löschung gibt es nicht; ohne MuckiLog
gilt die Monolog-Konfiguration des Shops (Shopware-Default: Tagesdateien, 14 werden behalten,
`shopware.logger.file_rotation_count`). Beides mit dem Löschkonzept abstimmen und in die Datenschutzhinweise für
Administrationsbenutzer aufnehmen.

### Login-Ablauf
1. Benutzername und Passwort wie bisher (`grant_type=password`).
2. Gilt 2FA, antwortet der Token-Endpunkt mit `401`, `error: "mucki_2fa_required"`, einer Challenge (300 s gültig,
   höchstens 5 Versuche, einmal verwendbar) und den nutzbaren Methoden. Die Administration zeigt den zweiten Schritt:
   6-stelliger Code der Authenticator-App (30 s, ±1 Zeitfenster, kein Zeitschritt zweimal) oder Code per E-Mail
   („Code senden“), alternativ ein Wiederherstellungscode, dazu „Gerät für N Tage merken“.
3. `grant_type=mucki_2fa` tauscht Challenge + Code gegen die Tokens. Refresh funktioniert wie bisher (ohne zweiten Faktor).
4. Bei `required` nach Ablauf der Frist läuft im Login die Einrichtung (QR-Code + Schlüssel, Bestätigungscode) mit
   der Challenge als Berechtigung; danach werden die 10 Wiederherstellungscodes einmalig angezeigt.

Profil → Tab „Zwei-Faktor-Authentifizierung“: Authenticator-Apps und den E-Mail-Code hinzufügen/entfernen,
Wiederherstellungscodes neu erzeugen, gemerkte Geräte ansehen und widerrufen. Methoden hinzufügen/entfernen und Wiederherstellungscodes neu
erzeugen verlangen das Passwort (Core-Verify-Modal); das Widerrufen eines gemerkten Geräts nicht.

Passwort-Bestätigung (`scope=user-verified`): Wird ein gültiges Bearer-Token **desselben Users** mitgeschickt, reicht
das Passwort. Ohne dieses Token gilt der normale zweistufige Ablauf.

### Code per E-Mail
Der User bekommt einen 6-stelligen Code an seine Admin-E-Mail-Adresse (`user.email`; eine andere Zieladresse ist nicht
wählbar).
- **Einrichtung:** im Profil („E-Mail-Code hinzufügen“, Passwort-Bestätigung, Code an die aktuelle Adresse, eingeben)
  oder – nur mit `allowEmailOnly` – in der Pflicht-Einrichtung beim Login. Die Bestätigung belegt, dass die Adresse dem
  User gehört. Pro User höchstens eine E-Mail-Methode; die erste bestätigte Methode erzeugt die
  Wiederherstellungscodes, die Einrichtungs-Meldung (siehe oben) gilt auch hier.
- **Login:** Der User wählt „Code per E-Mail“ und klickt „Code senden“. Ist E-Mail seine einzige nutzbare Methode,
  geht der Code schon mit der `401`-Antwort raus (ohne Klick).
- **`allowEmailOnly` (Default aus) und die Schwäche von E-Mail:** Wer das Postfach kontrolliert, kann auch das
  Admin-Passwort zurücksetzen (Shopware schickt den Passwort-Reset an dieselbe Adresse) und hat damit beide Faktoren.
  Deshalb ist E-Mail standardmäßig nur als *zusätzliche* Methode einrichtbar (der User hat schon eine nutzbare
  Authenticator-App), und die Pflicht-Einrichtung bietet sie nicht an. Nur einschalten, wenn dieser Kompromiss bewusst
  gewollt ist. Das Ausschalten sperrt niemanden aus: Bestehende E-Mail-Methoden bleiben gültig, und das Entfernen der
  anderen Methoden, sodass nur E-Mail bleibt, ist weiter möglich.
- **Sofortversand:** Das Plugin rendert die Code-Mail selbst (Mail-Vorlage „Mucki Admin 2FA: Anmeldecode per E-Mail“,
  technischer Name `mucki_admin_2fa.email_code`, de/en, Admin-Sprache des Users, sonst Systemsprache) und übergibt sie
  **direkt an den Mail-Transport** des Shops (`mailer.transports`, also die SMTP-/Mailer-Einstellungen des Shops), an
  der Message-Queue vorbei: Der Code kommt auch ohne laufenden Message-Worker an. Absender wie im Core
  (`core.basicInformation.email`, sonst `core.mailerSettings.senderAddress`). Ist der Versand abgeschaltet
  (`core.mailerSettings.disableDelivery`, `core.staging`), kein Absender konfiguriert oder scheitert der Transport,
  sieht der User „Code konnte nicht gesendet werden“ und kann eine andere Methode oder einen Wiederherstellungscode
  nutzen; nichts wird still verschluckt.
- **Keine BCC:** Code-Mails gehen nie in Kopie an `core.mailerSettings.deliveryAddress` (diese Adresse würde gültige
  Login-Codes mitlesen).
- **Schutz des Fehler-Logs:** Scheitert ein Versand, feuert Symfony `FailedMessageEvent`, und der Core-
  `FailedMessageSubscriber` würde die Mail (6.6: die komplette Mail mit Code und Adresse; 6.7: die Empfänger) ins
  `log_entry` schreiben. **Nur** für die eigenen Code-Mails stoppt das Plugin das Event vor dem Core-Subscriber und
  loggt selbst `email_code_failed` mit User-ID und Exception-Klasse. Alle anderen Mails des Shops werden wie bisher
  geloggt.
- **Grenzen:** Ein Code gilt 600 s, aber nie länger als seine Challenge (Login-Challenges leben 300 s); ein neuer Code
  ersetzt den alten. Erneut senden nach 60 s, höchstens 5 Mails pro Challenge (danach neu anmelden), und pro User
  höchstens eine Mail je 60 s und 10 Mails pro gleitender Stunde über alle Challenges (sonst ließe sich das Postfach
  mit Neu-Logins fluten). Ein gescheiterter Versand zählt nur für die 60 s, nicht für die 5/10. Für die Prüfung
  gelten die normalen Grenzen (5 Versuche pro Challenge, Sperre).
- **Adresswechsel:** Die Methode speichert den (verschlüsselten) Fingerabdruck der Adresse, für die sie bestätigt
  wurde. Sobald `user.email` abweicht – egal wie geändert (Administration, API, SQL) –, ist die Methode unbrauchbar:
  Sie wird beim Login nicht angeboten, zählt nicht als eingerichtet, und das Profil zeigt „deaktiviert – Adresse
  geändert“ mit „Neu bestätigen“ (neuer Code an die neue Adresse). Wird die Adresse über die DAL geändert
  (Administration, API, CLI), bekommt die **alte** Adresse eine Meldung (Mail-Vorlage `mucki_admin_2fa.email_changed`,
  de/en, Core-`MailService`, also über die Queue) und `email_method_invalidated` wird geloggt; keine Meldung, wenn die
  Methode schon unbrauchbar war oder die Adresse zurückgeändert wird. War E-Mail die letzte nutzbare Methode, greift
  beim nächsten Login die Richtlinie (bei `required`: Einrichtung).
- **Bestehende Shops:** Von 0.1.x aktualisierte Shops behalten die gespeicherten `enabledMethods` `["totp"]`. E-Mail
  bleibt aus, bis der Betreiber „Code per E-Mail“ in den aktivierten Methoden einschaltet; kein Update-Schritt ergänzt
  sie.

### Service-Konten und Skripte
Skripte, CI oder Tools, die sich mit Benutzername und Passwort anmelden, scheitern, sobald für den User 2FA gilt.
- Auf eine **Integration** (`client_credentials`) umstellen – Integrationen fragen nie einen zweiten Faktor ab, oder
- den User als **Service-Konto** markieren (Benutzerdetail → Karte „Zwei-Faktor-Authentifizierung“ → „Als
  Service-Konto befreien“, Recht `mucki_admin_2fa.exempt`; Setzen und Aufheben mit Passwort-Bestätigung).

> **Achtung:** Ein befreiter User meldet sich nur mit dem Passwort an, auch wenn Methoden eingerichtet sind. Nur für
> Service-Konten mit starkem Passwort. Niemand kann sich selbst befreien; einen Admin kann nur ein Admin befreien.

### Notfall-Reset
- **UI:** Benutzerdetail → „2FA zurücksetzen“ (Recht `mucki_admin_2fa.reset`, mit Passwort-Bestätigung im Verify-Modal). Nicht für sich selbst; einen Admin
  kann nur ein Admin zurücksetzen.
- **CLI:** `bin/console mucki:admin-2fa:reset <benutzername>`

Der Reset löscht alle Methoden (auch unbestätigte), Wiederherstellungscodes, gemerkte Geräte und offene Challenges
und hebt eine Login-Sperre auf. Der Fristbeginn bleibt: Bei `required` und abgelaufener Frist muss der User beim
nächsten Login sofort neu einrichten – ein Reset öffnet nie ein Zeitfenster nur mit Passwort.

`bin/console mucki:admin-2fa:status [<benutzername>]` zeigt den Überblick.

### Letzter Ausweg
Bei `required` und abgelaufener Frist hilft der Reset allein nicht, wenn sich die Einrichtung im UI nicht abschließen
lässt (z. B. fehlende Admin-Artefakte im Build, Build-Fehler, headless Projekt ohne Administration): Der nächste Login
verlangt wieder die Einrichtung. Dann auf der Shell:
- `bin/console system:config:set MuckiAdmin2FA.config.policy optional` (oder `off`), danach `bin/console cache:clear`, oder
- `bin/console plugin:deactivate MuckiAdmin2FA` und `bin/console cache:clear` (der Core-`password`-Grant gilt dann wieder).

Vorsorge: **mindestens zwei Admins mit 2FA** einplanen oder dafür sorgen, dass jemand Shell-Zugang hat. Ohne beides
gibt es aus einer ausgesperrten Administration keinen Weg heraus.

### Rechte (ACL)
Rollengruppe „Zwei-Faktor-Authentifizierung“ unter *Weitere Berechtigungen*: `mucki_admin_2fa.reset`,
`mucki_admin_2fa.exempt`. Beide hängen an `users_and_permissions.viewer` (die Aktionen liegen im Benutzerdetail).
Die Status-Badges in der Benutzerliste brauchen `user:read`.

### Admin-API
Routen unter `/api/_action/mucki-admin-2fa/`: `me…` (eigenes Konto inkl. `email`, `email/{id}/resend`,
`email/{id}/confirm`; Änderungen mit `user-verified`-Token; Status je Methode mit `usable`, bei E-Mail `emailHint`,
dazu `emailSetupAllowed`), `users/status?ids[]=…` (`user:read`, Antwort
`{"users": {"<userId>": {"configured", "exempt", "inGrace", "types"}}}`, mit `mucki_admin_2fa.reset` zusätzlich
`lastEnrolment` `{at, via, ip}` oder `null`), `users/{id}/reset`, `users/{id}/exempt`, `challenge/totp` (ohne Login,
nur mit gültiger Einrichtungs-Challenge), `challenge/email` (ohne Login, Challenge als Berechtigung, Antwort
`200 {resend_in, email_hint}`). Fehlercodes für E-Mail: `429 MUCKI_ADMIN_2FA__EMAIL_THROTTLED` (`meta.retry_after`,
`0` = Challenge erschöpft, kein `Retry-After`-Header), `503 MUCKI_ADMIN_2FA__EMAIL_FAILED`,
`403 MUCKI_ADMIN_2FA__METHOD_NOT_ALLOWED`. Die `401 mucki_2fa_required` enthält zusätzlich `email_hint` und nach einem
automatischen Versand `email_sent`, `email_resend_in`, ggf. `email_error` (`throttled` | `send_failed`; `send_failed`
umfasst auch abgeschalteten Versand: `disableDelivery`, `core.staging`, kein Absender).
Details siehe englischer Teil.

### Sperre und Rate-Limits
- Pro Challenge 5 Versuche.
- Pro User: 10 Fehlversuche in einem **festen** 15-Minuten-Fenster sperren den zweiten Schritt für 15 Minuten
  (`429`, `mucki_2fa_locked`, `retry_after`). Wegen des festen Fensters sind an der Fenstergrenze bis zu ~18 Versuche möglich.
- Das Core-Rate-Limit für falsche Passwörter bleibt; ein richtiges Passwort mit Challenge setzt es zurück wie ein erfolgreicher Login.
- E-Mail-Codes: erneut senden nach 60 s, 5 Mails pro Challenge, pro User 60 s Abstand und 10 Mails pro gleitender
  Stunde (siehe „Code per E-Mail“).
- **Restrisiko:** Annahmen: Der Angreifer kennt das Passwort, Limit 10 Fehlversuche pro festem 15-Minuten-Fenster
  (96 Fenster = 960 Versuche pro Tag), gleichzeitig sind 3 von 10⁶ Codes gültig (±1 Schritt). Trefferchance pro
  Versuch p = 3/10⁶; mindestens ein Treffer nach n Versuchen = 1 − (1 − p)ⁿ → ≈ 0,3 % pro Tag (n = 960), ≈ 2 % pro
  Woche, ≈ 8 % pro 30 Tage. Der echte User ist während des Angriffs gesperrt; wiederholte `user_locked_out`-Warnungen
  im Log sind ein Alarmzeichen. Ein geleaktes Passwort sofort ändern.

### Protokollierung
Über den Standard-`logger`. Mit MuckiLogPlugin nach `var/log/admin2fa.muwa.log` (im MuckiLog-Log-Viewer sichtbar).
Ist MuckiLog installiert, aber deaktiviert, wird nichts geschrieben. Ohne MuckiLog landen die Einträge im Standard-Log.
Nie geloggt: Secrets, Codes, Device-/Challenge-/Recovery-Tokens, Passwörter, E-Mail-Adressen.

### Grenzen und bekannte Restrisiken
- **Nicht abgedeckt:** SSO-Logins (6.7), fremde Identity-Provider (z. B. `heptacom_admin_open_auth_one_time_token`)
  und Integrationen. Dort ist der Identity-Provider für MFA zuständig.
- **Authorization-Code-Flow** (6.7, z. B. MCP/Public Clients): indirekt abgedeckt. Das Freigeben einer Anfrage
  (`/api/oauth/authorize`) braucht ein gültiges Admin-Token, das es nur nach einem Login mit zweitem Faktor gibt.
- **`APP_SECRET`:** Die TOTP-Secrets und die Adressbindung der E-Mail-Methoden sind mit einem aus `APP_SECRET`
  abgeleiteten Schlüssel verschlüsselt. Wird `APP_SECRET` geändert, sind sie ungültig – dann hilft nur ein
  Wiederherstellungscode oder ein Reset. Solche Methoden zählen weiter als eingerichtet: Der Login verlangt weiter den
  zweiten Faktor (nie eine Einrichtung nur mit Passwort); wer nur E-Mail hatte, bekommt eine Challenge mit leerer
  `methods`-Liste, der Login-Schritt fragt dann nach einem Wiederherstellungscode.
- **Fremde Plugins mit eigenem `password`-Grant:** Das Plugin ersetzt den Core-Grant mit Priorität 127. Ein Plugin,
  das einen eigenen `password`-Grant mit Priorität **unter 127** registriert, würde unseren ersetzen.
- **Ohne Administration** ist der Schutz aktiv, es fehlt nur die Oberfläche.
- **6.8:** Der Routen-Import per `routes.xml` ist in 6.7 deprecated und muss vor 6.8 auf PHP-Routen umgestellt werden.
- Der Reset widerruft keine bestehenden Sitzungen/Refresh-Tokens.
- **E-Mail als zweiter Faktor** ist schwächer als eine Authenticator-App: Das Postfach ist auch der Kanal für den
  Passwort-Reset (deshalb `allowEmailOnly` standardmäßig aus). Die Meldung beim Adresswechsel ist best effort (nur
  DAL-Schreibzugriffe).

### Build und Release
Zwei Artefakte in `src/Resources/public/administration/` (gitignored): **erst Vite** (6.7/master, in einem 6.7-Shop
bauen), **dann Webpack** (6.6, in einem 6.6-Shop bauen). Der Vite-Build leert den Ordner, Webpack lässt `.vite/` und
`assets/` stehen. Das Release-Zip muss beide enthalten.

#### Release
1. `version` in `composer.json` erhöhen, Abschnitt `### [X.Y.Z]` in `CHANGELOG.md` ergänzen, nach `main` mergen.
2. Tag pushen: `git tag vX.Y.Z && git push origin vX.Y.Z` (Tag = `v` + Version aus `composer.json`).
3. `.github/workflows/release.yml` baut beide Admin-Artefakte nur für dieses Plugin (Vite in einem 6.7-Shop, Webpack in
   einem 6.6-Shop), packt `git archive` des Tags plus beide Artefakte in `MuckiAdmin2FA-vX.Y.Z.zip`, prüft das Zip
   (`tests/Artifacts/release-archive-test.sh`) und hängt Zip und `.sha256` an das GitHub-Release (legt es bei Bedarf mit
   dem CHANGELOG-Abschnitt als Text an). Wiederholen per „Run workflow“ mit dem Tag. Pull Requests, die den Workflow
   ändern, laufen als Probelauf (Zip nur als Workflow-Artefakt, kein Release).

Das Zip ist für die manuelle Installation gedacht (Upload in der Shopware-Administration oder Entpacken nach
`custom/plugins`). Es enthält ein **Mini-`vendor/`** nur mit den Bibliotheken, die weder Shopware 6.6 noch 6.7
mitbringt: `spomky-labs/otphp`, `bacon/bacon-qr-code`, `dasprid/enum`, `paragonie/constant_time_encoding` (was beide
Shopware-Versionen liefern, etwa `psr/clock` oder `symfony/deprecation-contracts`, kommt aus dem Shop). Dessen Autoloader
wird hinten angehängt: Hat das Projekt eine dieser Bibliotheken selbst, gewinnt der Projekt-Autoloader.
Composer-Installationen (Path/VCS) brauchen kein `vendor/` im Plugin: Composer installiert die Abhängigkeiten im Projekt,
und das Plugin lädt `vendor/autoload.php` nur, wenn es existiert. Sie enthalten auch keine gebaute Administration: im
Projekt selbst bauen (`bin/build-administration.sh`), wie bei anderen Plugins. Ein Packagist-Schritt
ist noch nicht enthalten (mögliche Erweiterung, siehe Packagist-Job im MuckiSafeAgentPlugin).

### Tests
Siehe englischer Teil. `phpunit.xml` erzwingt ein Test-`APP_SECRET` mit 64 Zeichen (der HS256-JWT-Signer braucht
mindestens 256 Bit).
