# MuckiAdmin2FA – Design

Stand: 31.12.2026 · Ziel: Shopware 6.6 und 6.7 (entwickelt gegen 6.7.17, geprüft gegen 6.6.10) · PHP 8.3–8.5 · Repo: `muckiware/MuckiAdmin2FA` (public) · Ablage im Projekt: `custom/static-plugins/MuckiAdmin2FA`

## 1. Absicht und Warum

Die Shopware-Administration bekommt einen zweiten Faktor beim Login. Shopware 6.7 bringt dafür im Core nichts mit.

Ziel ist doppelt:
- **Sicherheit:** Ein geleaktes oder erratenes Admin-Passwort allein reicht nicht mehr für den Zugang.
- **Akzeptanz:** Admins sollen dem Projekt (Mucki-Plugin-Suite) vertrauen. Die 2FA muss sich vertraut anfühlen und darf im Alltag nicht nerven.

## 2. Ziele, Nicht-Ziele, Anti-Ziele

**Ziele**
- Drei Methoden für den zweiten Faktor: Authenticator-App (TOTP), Code per E-Mail, Passkey/Sicherheitsschlüssel (WebAuthn).
- Jeder Admin kann eine oder mehrere Methoden einrichten und wählt beim Login, welche er nutzt.
- Wiederherstellungscodes, unabhängig von der Methode.
- Shopweite Richtlinie in der Plugin-Konfiguration: **aus / freiwillig / Pflicht**, bei Pflicht mit Übergangsfrist in Tagen. Default: **freiwillig**.
- Notfall-Reset: durch einen anderen Admin in der Benutzerverwaltung (eigenes ACL-Recht) **und** per Konsolen-Befehl.
- „Gerät merken“ für X Tage (konfigurierbar, 0 = aus).
- Der zweite Faktor wird serverseitig erzwungen: Ohne ihn gibt es kein Access-Token.

**Nicht-Ziele**
- Keine 2FA für Integrationen (`client_credentials`). Diese haben keinen Benutzer, eine 2FA würde Schnittstellen brechen.
- Keine 2FA für SSO-Logins (`Framework/Sso`, `ShopwareGrantType`). Der Auth-Code-Grant (6.7, MCP/Public Clients) ist kein SSO, er ist über das Approve abgedeckt (siehe §4). Dort ist der Identity-Provider für MFA zuständig. Dasselbe gilt für fremde Grants externer Identity-Provider, z. B. `heptacom_admin_open_auth_one_time_token` aus `heptacom/shopware-platform-admin-open-auth`, das in muckidrive im Einsatz ist (Claude's call). Das Plugin ersetzt ausschließlich den Grant `password`.
- Keine erneute Abfrage bei Token-Refresh (`refresh_token`-Grant). Der zweite Faktor gilt pro Passwort-Anmeldung.
- Keine 2FA für Storefront-Kunden.
- Kein SMS-Versand.
- Keine Steuerung der Pflicht pro Rolle (bewusst verworfen, siehe §4). Ausnahmen gibt es nur pro User als Service-Konto (§5.3).

**Anti-Ziele** (wäre ein Fehlschlag, auch wenn es technisch funktioniert)
- Es gibt einen Weg zu einem vollwertigen Admin-Token mit nur Benutzername + Passwort, obwohl für den User 2FA gilt.
- Ein Shop kann sich komplett aussperren, ohne dass es einen Ausweg gibt.
- Das Installieren des Plugins überrumpelt Admins, z. B. durch sofortige Pflicht.
- Die 2FA ist so lästig, dass Betreiber sie wieder abschalten.

## 3. Rahmenbedingungen

- **Login-Mechanik in 6.7** (Unterschiede zu 6.6 siehe §5.13): Die Admin-Oberfläche holt Tokens über `POST /api/oauth/token` (league/oauth2-server).
  - `grant_type=password` mit `client_id=administration` ist der normale Login (`login.service.ts`).
  - Derselbe Grant mit `scope=user-verified` dient der Passwort-Bestätigung vor sensiblen Aktionen (`verifyUserByUsername`).
  - `refresh_token` erneuert Tokens.
  - Die Grants baut `Shopware\Core\Framework\Api\OAuth\GrantTypeFactory`. Die Klasse ist `final` und `@internal`.
  - Die Grants werden in `ApiAuthenticationListener::setupOAuth` (`kernel.request`, Priorität 128) per `AuthorizationServer::enableGrantType()` registriert, gespeichert nach Grant-Identifier.
  - `ShopwarePasswordGrantType` ist `@internal` und erweitert `League\OAuth2\Server\Grant\PasswordGrant`.
- **OAuth-Authorize** (`/api/oauth/authorize`, Approve per POST) verlangt bereits ein gültiges Admin-Token. Es ist damit über den Login abgedeckt.
- **Static-Plugin:** Abhängigkeiten werden auf Projektebene per `composer require` installiert (siehe bestehende Mucki-Plugins).
- **Konventionen:** LightsOn-PHP-Standards (strict_types, final, readonly, ≤30 Zeilen/Methode, ≤4 Parameter). Namespace `MuckiAdmin2FA\`, Composer-Name `muckiware/admin-2fa-plugin`, `require`: `shopware/core: ~6.6.0 || ~6.7.0`, `php: ~8.3.0 || ~8.4.0 || ~8.5.0`, `ext-sodium` und die Bibliotheken für TOTP/QR (`spomky-labs/otphp: ^11.4`, `bacon/bacon-qr-code: ^3.0`, `paragonie/constant_time_encoding: ^2.6 || ^3.0`; `otphp` ab 11.4, weil `withLabel()`/`withIssuer()` erst dort existieren, geprüft in Task 14: löst in sw66/6.6.10.5 und sw67/6.7.17 auf 11.6.2 auf); keine Abhängigkeit auf eine Administration; `suggest`: `shopware/administration` oder `muckiware/master` (siehe §5.13, entschieden vom User).
- **Bekannte 6.7-Fallen im Admin:**
  - `:help-text` nicht in `sw-modal` verwenden.
  - `sw-textarea-field` nur mit `update:modelValue` nutzen.
  - `$tc` nicht mit 3 Argumenten und Named Values verwenden.
- **Git:** Der User committet selbst, Claude committet nicht.

## 4. Betrachtete Ansätze

| Ansatz | Kurz | Bewertung |
|---|---|---|
| **A) Zweistufiger Login im OAuth-Ablauf** | Der Password-Grant gibt bei aktiver 2FA kein Token aus, sondern eine Challenge. Ein eigener Grant tauscht Challenge + Faktor gegen Tokens. | **Gewählt.** Ohne Faktor gibt es nie ein Token, die Sicherheit hängt nicht an der Abdeckung einzelner Routen. Passkey-Challenges passen sauber hinein. |
| B) Token zuerst, dann sperren | Das Token wird normal ausgegeben, aber als „unbestätigt“ markiert. Ein Listener blockiert alle Routen bis zur Bestätigung. | Verworfen: Vor der 2FA existiert ein gültiges Token. Jede übersehene Route wäre eine Lücke, und Refresh müsste den Zustand mitführen. |
| C) Nur in der Admin-Oberfläche | Die Login-Maske fragt den Code ab, der Server prüft nichts. | Verworfen: trivial umgehbar per direktem API-Aufruf. |

Richtlinie: geprüft wurden „freiwillig“, „Pflicht shopweit mit Frist“ und „Pflicht pro Rolle“. Gewählt wurde **konfigurierbar aus/freiwillig/Pflicht mit Übergangsfrist**. Pro Rolle wäre mehr Konfigurationsaufwand ohne klaren Bedarf.

Notfall: geprüft wurden „Reset durch Admin“, „Konsolen-Befehl“ und „beides“. Gewählt wurde **beides**.

## 5. Entscheidungen zum Wie

### 5.1 Login-Ablauf

```
Admin-UI                        /api/oauth/token
  │ grant_type=password ─────────▶ Passwort ok?
  │                                ├─ 2FA nicht nötig/aktiv ──▶ Tokens (wie bisher)
  │                                ├─ Gerät gemerkt & gültig ─▶ Tokens
  │◀── 401 {error:"mucki_2fa_required",
  │         challenge, methods[], webauthnOptions?, setupRequired?}
  │ grant_type=mucki_2fa
  │   challenge, method, code | webauthnAssertion | recoveryCode,
  │   rememberDevice? ─────────────▶ Faktor ok? ──▶ Tokens (+ Device-Token)
```

- Das Plugin registriert in einem eigenen `kernel.request`-Subscriber **nach** Priorität 128 (z. B. 127):
  - einen eigenen Password-Grant (Identifier `password`), der den Core-Grant im `AuthorizationServer` ersetzt,
  - einen neuen Grant `mucki_2fa`.
- **Kein Decorator auf `GrantTypeFactory`**, da sie `final`/`@internal` ist.
- Der eigene Password-Grant erweitert `PasswordGrant` und übernimmt die Logik des Core-Grants: `removeExternalToken`, `UserService`.
- Gegen das Kopieren von `@internal`-Code sichert ein Test ab, der bei Core-Änderungen anschlägt.
- **Challenge:**
  - Inhalt: signiertes, kurzlebiges Token (5 Minuten) mit `userId`, `scope`, `clientId` und Nonce.
  - Gespeichert serverseitig mit Einmal-Verwendung, damit ein Replay nicht möglich ist.
  - Fehlversuche je Challenge sind begrenzt (z. B. 5), danach ist die Challenge ungültig.
- **Fehlerantwort:** im OAuth-Fehlerformat, damit Fremd-Clients sauber scheitern.
- **Rate-Limiting** für `mucki_2fa` pro User/IP. Ob dafür der Shopware-RateLimiter (`shopware.api.rate_limiter`) genutzt wird oder ein eigener, entscheidet der Builder.

### 5.2 Passwort-Bestätigung (`scope=user-verified`)

- Ein `user-verified`-Token ist ein vollwertiges Token. Würde der Scope die 2FA überspringen, wäre das eine Lücke.
- **Entscheidung (Claude's call):**
  - Kommt der Password-Grant mit `scope=user-verified` zusammen mit einem gültigen Bearer-Token **desselben Users** (Header `Authorization`), reicht das Passwort. Der Admin ist ja bereits mit 2FA angemeldet.
  - Ohne ein solches Token gilt der normale zweistufige Ablauf.
  - Das Admin-JS muss dafür beim `verifyUserByUsername`-Aufruf den aktuellen Bearer mitsenden. Das wird per Override im `loginService` erledigt.

### 5.3 Richtlinie

Die Plugin-Konfiguration (`config.xml`) enthält:
- `policy`: `off` | `optional` | `required`, Default `optional`.
- `gracePeriodDays`: int, Default 7.
  - Die Frist läuft je User ab dem ersten Login nach Aktivierung der Pflicht. Der Zeitpunkt wird pro User gespeichert.
  - Während der Frist erscheint ein Hinweis mit Link zur Einrichtung.
  - Nach Ablauf führt der Login zwingend durch die Einrichtung (`setupRequired: true` in der Challenge-Antwort). Die Einrichtung läuft dabei mit der Challenge als Berechtigung, ein Token gibt es erst nach erfolgreicher Einrichtung und Bestätigung.
  - **Restrisiko der Setup-Challenge:** Wer das Passwort eines Users kennt, der noch keine Methode hat (Frist abgelaufen oder Reset), kann über die Setup-Challenge eine eigene Methode einrichten und sich damit anmelden. Das lässt sich ohne zweiten Kanal nicht verhindern. **Gegenmaßnahme (Entscheidung des Users):** Jede neu bestätigte Methode, ob über die Setup-Challenge beim Login (`login_setup`) oder im Profil (`profile`), wird mit Zeitpunkt, IP (`Request::getClientIp()`, berücksichtigt Trusted Proxies), User-Agent und Weg an der Methode gespeichert (§5.5), als `method_enrolled` geloggt (§5.10) und dem User per Mail gemeldet (Vorlage `mucki_admin_2fa.method_enrolled`, de/en, direkt über den Core-`MailService` ohne Flow, an die E-Mail des Users, Sprache nach seiner Admin-Locale, Rückfall Systemsprache). Die Mail sagt „Warst Du das nicht? Wende Dich sofort an Deinen Administrator und ändere Dein Passwort.“ Sie enthält weder Secret noch Codes. Die Übergabe an den Mailer läuft beim Login erst nach der Token-Ausgabe, im Profil nach der Bestätigung (Shopware routet `SendEmailMessage` per Default `async`, verschickt wird also vom Message-Worker); Fehler werden geschluckt und ohne personenbezogene Daten (nur User-ID) geloggt, User ohne E-Mail werden übersprungen. Das Audit erscheint im Profil je Methode und in der Benutzerverwaltung (§5.8). Der Angriff wird so nicht verhindert, aber sichtbar.
- `rememberDeviceDays`: int, Default 30, 0 = aus. 0 schaltet auch bereits gemerkte Geräte ab; ein verkürzter Wert gilt auch für bestehende Tokens (Alter ab `created_at`, zusätzlich zum gespeicherten `expires_at`).
- `enabledMethods`: Mehrfachauswahl totp/email/webauthn, Default alle.
- `notifyOnEnrolment`: bool, Default `true`. Schaltet nur die Mail bei einer neuen Methode ab; Audit-Spalten und Log-Zeile werden immer geschrieben.
- **Frist nur einmal pro User (Claude's call):** `grace_started_at` wird beim ersten Login nach Aktivierung der Pflicht gesetzt und danach nie zurückgesetzt, auch nicht, wenn die Richtlinie umgeschaltet wird oder ein Reset passiert. Nach einem Reset bei aktiver Pflicht, deren Frist schon abgelaufen ist, muss der User beim nächsten Login sofort einrichten (`setupRequired`). Ein Reset schaltet also nie einen Zeitraum frei, in dem nur das Passwort reicht.
- **Methoden abschalten (Claude's call):** Eine Methode aus `enabledMethods` zu entfernen verhindert nur, dass sie neu eingerichtet wird. Bereits eingerichtete Methoden bleiben für den Login gültig. Damit sperrt das Abschalten niemanden aus, und es öffnet auch keinen Login nur mit Passwort. Die Config weist darauf hin.
- **Service-Konten (entschieden vom User):** Ein Admin-User kann als „Von der 2FA-Pflicht befreit (Service-Konto)“ markiert werden, für Skripte, CI oder Tools, die sich per Password-Grant anmelden. Das Flag liegt in `mucki_admin_2fa_user_state` (`exempt`, `exempt_by`, `exempt_at`). Für befreite User verlangt der Password-Grant nie einen zweiten Faktor, auch nicht, wenn sie selbst Methoden eingerichtet haben. Setzen und Entfernen geht nur mit dem ACL-Recht `mucki_admin_2fa.exempt` und wird protokolliert. Ein User kann sich nicht selbst befreien. Für Users mit `admin=true` gilt dieselbe Rangfolge wie beim Reset.
- Bei `policy=off` greift das Plugin gar nicht ein. Eingerichtete Methoden bleiben gespeichert.
- Bei `optional` gibt es einen dezenten Hinweis im Admin für User ohne 2FA.

### 5.4 Methoden

- **TOTP:**
  - Bibliothek `spomky-labs/otphp`, RFC 6238, 30 s, 6 Stellen, ±1 Zeitfenster.
  - Einrichtung per QR-Code plus Klartext-Secret, bestätigt durch einen ersten Code.
  - Wiederverwendung desselben Codes im selben Zeitfenster wird abgelehnt.
- **E-Mail:**
  - 6-stelliger Code, 10 Minuten gültig, gehasht gespeichert.
  - Versand über eine eigene Shopware-Mail-Vorlage (Mail-Template-Typ per Migration, Deutsch und Englisch).
  - Ziel ist die E-Mail-Adresse des Admin-Users.
  - Der Versand wird erst ausgelöst, wenn der User E-Mail im zweiten Schritt wählt, oder automatisch, wenn E-Mail seine einzige Methode ist.
  - Erneutes Senden frühestens nach 60 s.
- **Passkey (WebAuthn):**
  - Bibliothek `web-auth/webauthn-lib`.
  - RP-ID = Host der Admin-URL. Mehrere Schlüssel pro User, jeweils mit Namen.
  - Bei der Challenge-Antwort werden `PublicKeyCredentialRequestOptions` mitgeliefert, wenn der User Passkeys hat.
  - Domain-Bindung ist dokumentiert (Staging/Prod brauchen getrennte Registrierung).
- **Wiederherstellungscodes:**
  - 10 Stück, einmal verwendbar, gehasht gespeichert (`password_hash`).
  - Sie werden bei der ersten Einrichtung angezeigt und können neu erzeugt werden (das macht die alten ungültig).
  - Login mit Code ist im zweiten Schritt als Alternative wählbar.

### 5.5 Datenhaltung

Eigene Entities/Tabellen per Migration:
- `mucki_admin_2fa_method`: `user_id`, `type`, `name`, `secret` bzw. Credential-Daten (verschlüsselt), `last_used_at`, `created_at`, dazu das Einrichtungs-Audit `confirmed_at`, `confirmed_ip` (VARCHAR(45)), `confirmed_user_agent` (VARCHAR(255), gekürzt), `confirmed_via` (`login_setup` | `profile`). Die Audit-Spalten kommen per eigener, idempotenter Migration und werden im selben bedingten UPDATE wie `confirmed_at` gesetzt (`WHERE confirmed_at IS NULL`). Sie werden mit der Methode bzw. dem User gelöscht (Entfernen, Reset, `ON DELETE CASCADE`).
- `mucki_admin_2fa_recovery_code`: `user_id`, `hash`, `used_at`.
- `mucki_admin_2fa_trusted_device`: `user_id`, `token_hash`, `user_agent`, `expires_at`.
- `mucki_admin_2fa_challenge`: Challenge-ID, `user_id`, `expires_at`, `attempts`, optional E-Mail-Code-Hash und WebAuthn-Challenge.
- `mucki_admin_2fa_user_state`: `user_id`, `grace_started_at`, `preferred_method` (plus Exempt- und Lockout-Felder). `policy_notified_at` war vorgesehen, wird nicht gebraucht und gibt es in der Migration nicht.

Für alle Tabellen gilt:
- Fremdschlüssel auf `user` mit `ON DELETE CASCADE`.
- Die Verschlüsselung der Secrets nutzt `sodium` (secretbox) mit einem Schlüssel, der aus `APP_SECRET` abgeleitet wird. Dokumentiert ist: Wird `APP_SECRET` geändert, sind die TOTP-Secrets ungültig und die User müssen per Reset neu einrichten.
- Beim Deinstallieren ohne „Daten behalten“ werden die Tabellen, der Mail-Template-Typ `mucki_admin_2fa.method_enrolled` und seine Vorlagen gelöscht; mit „Daten behalten“ bleibt alles.

### 5.6 Gerät merken

- Nach erfolgreichem zweiten Faktor mit `rememberDevice=true` erzeugt der Server ein zufälliges Device-Token. Die Antwort liefert es mit, gespeichert wird nur sein Hash.
- Die Admin-UI legt das Token in `localStorage` ab, pro User, und sendet es beim Password-Grant als Parameter `mucki_2fa_device` mit.
- Ist das Token gültig und passt es zum User, gibt der Password-Grant direkt Tokens aus.
- Ein Reset oder das Entfernen aller Methoden löscht die gemerkten Geräte des Users.
- Der User kann seine gemerkten Geräte im Profil einsehen und widerrufen.

### 5.7 Administration (UI)

- **Login (`sw-login-login`-Override):**
  - Erkennt `mucki_2fa_required` und zeigt einen zweiten Schritt: Methodenauswahl (voreingestellt die zuletzt genutzte), Code-Feld bzw. Passkey-Button, Link „Wiederherstellungscode verwenden“, Checkbox „Gerät für X Tage merken“.
  - Bei `setupRequired` startet die geführte Einrichtung.
  - Der `loginService` wird erweitert. Die Token-Anfrage selbst bleibt Core-Code, das Plugin fängt die Fehlerantwort ab und ruft den `mucki_2fa`-Grant.
- **Profil (`sw-profile-index`):** neuer Tab „Zwei-Faktor-Authentifizierung“ mit:
  - Methoden einrichten und entfernen,
  - Passkeys benennen,
  - Wiederherstellungscodes neu erzeugen,
  - gemerkte Geräte verwalten.
  - Änderungen verlangen eine Passwort-Bestätigung (Core-Verify-Modal).
- **Benutzerverwaltung (`sw-users-permissions-user-detail`):**
  - Status-Anzeige (2FA aktiv / nicht eingerichtet / in Frist).
  - Button „2FA zurücksetzen“, nur mit dem ACL-Recht `mucki_admin_2fa.reset` (eigene ACL-Rolle im Bereich „Einstellungen“ bzw. „System“).
  - Ein User kann sich nicht selbst über diesen Weg zurücksetzen.
  - **Rangfolge (Claude's call):** Die 2FA eines Users mit `admin=true` kann nur ein User zurücksetzen, der selbst `admin=true` hat. Geprüft wird in der Route, die UI blendet den Button entsprechend aus.
- **Service-Konto-Markierung** in der Benutzerverwaltung (Schalter, nur mit `mucki_admin_2fa.exempt`). Befreite Konten werden in Detail und Liste deutlich gekennzeichnet.
- **Hinweis-Banner** für User ohne 2FA (bei `optional`) bzw. in der Frist (bei `required`).
- Snippets in de-DE und en-GB.

### 5.8 Admin-API (Plugin-Routen)

- Routen unter `/api/_action/mucki-admin-2fa/...` für Einrichtung, Bestätigung, Entfernen, Recovery-Neuerzeugung, Gerätewiderruf und Reset.
- Alle sind ACL-geschützt.
- `GET /users/status?ids[]=…` liefert `{users: {<userId>: {configured, exempt, inGrace, lastEnrolment?}}}`. `lastEnrolment` (`{at, via, ip}` der zuletzt bestätigten Methode oder `null`) kommt nur, wenn der Aufrufer das Recht `mucki_admin_2fa.reset` hat, weil die IP anderer Admins sensibel ist; sonst fehlt der Schlüssel. Die Benutzerdetail-Karte zeigt daraus „Zuletzt eingerichtet: {Datum}, {Weg}, IP {ip}“.
- `GET /me` liefert je Methode zusätzlich `confirmedAt`, `confirmedVia`, `confirmedIp` (eigene Daten; der User-Agent wird nicht ausgeliefert). Das Profil zeigt „Eingerichtet am {Datum} über {Login-Einrichtung|Profil} von IP {ip}“.
- Die Eigenverwaltung erfordert ein `user-verified`-Token. Der Reset erfordert `mucki_admin_2fa.reset`. **Reset und Service-Konto-Flag (setzen/entfernen) in der Benutzerverwaltung verlangen zusätzlich ein `user-verified`-Token** (Entscheidung des Users, wie der Core beim Bearbeiten von Benutzern). Die Prüfung läuft als Erstes, vor Ziel-Lookup und Rangfolge-Prüfung (ACL 403 kommt davor durch den Core), damit keine Ziel-Informationen vor der Bestätigung preisgegeben werden; Fehler `403 MUCKI_ADMIN_2FA__USER_VERIFICATION_REQUIRED`. `/users/status` (lesend) bleibt ohne. Die CLI-Befehle bleiben unverändert (Shell-Zugriff = Vertrauen). UI: Bestätigungsdialog schließt, danach öffnet `sw-verify-user-modal` (nie zwei Modals gleichzeitig); „Befreiung aufheben“ verifiziert direkt.
- Die Einrichtung im Pflicht-Login (vor Token-Ausgabe) läuft über `auth_required=false`-Routen, die ausschließlich eine gültige Challenge akzeptieren.

### 5.9 Konsole

- `bin/console mucki:admin-2fa:reset <username>`: löscht Methoden (auch unbestätigte), Recovery-Codes, gemerkte Geräte und offene Challenges des Users und hebt eine Login-Sperre auf. Die Frist (`grace_started_at`) bleibt bestehen (siehe §5.3), ein Reset öffnet also keinen neuen Zeitraum nur mit Passwort.
- `bin/console mucki:admin-2fa:status [<username>]`: zeigt den Überblick.

### 5.10 Protokollierung (nach MuckiLogPlugin-Konvention, Vorgabe des Users)

Das Logging folgt der Konvention aus `MuckiLogPlugin/CLAUDE.md` und den übrigen Mucki-Plugins (`MuckiFacilityPlugin`, `MuckiSafeAgentPlugin`):

- **Injection:** Services und Controller bekommen `Psr\Log\LoggerInterface` per Constructor injiziert (den Default-Service `logger`). MuckiLog dekoriert diesen Service. Es gibt keinen eigenen Monolog-Channel und keine harte Abhängigkeit auf MuckiLog-Klassen.
- **Context-Konstante:** `MuckiAdmin2FA\Core\Defaults::DEFAULT_LOGGER_CONFIG = ['muwa', 'admin2fa']` wird bei **jedem** Log-Aufruf als Context übergeben, etwa `$this->logger->warning('…', Defaults::DEFAULT_LOGGER_CONFIG)`. Damit schreibt MuckiLog nach `var/log/admin2fa.muwa.log`, und die Datei erscheint im MuckiLog-Log-Viewer.
- **Kein assoziativer Context:** MuckiLog wertet den Context nur über die numerischen Indizes 0–2 aus. Zusätzliche Schlüssel wie `userId` würden ignoriert oder die Zuordnung brechen. Details (Benutzername bzw. User-ID, Methode, IP, Ergebnis, Auslöser) gehören deshalb **in den Meldungstext**, in einem einheitlichen Format. Ein kleiner Formatter-Helfer sorgt dafür.
- **Level:**
  - `info`: Einrichtung und Entfernung von Methoden (`method_enrolled` mit User-ID, Methode, Weg und IP), erfolgreicher zweiter Faktor, Gerät gemerkt, Einrichtungs-Mail übergeben bzw. übersprungen (`enrolment_mail_sent`, `enrolment_mail_skipped`). `enrolment_mail_sent` heißt „an den Mailer übergeben bzw. in die Queue eingereiht“, nicht „zugestellt“: `SendEmailMessage` ist per Default `async` geroutet, Zustellfehler sieht nur der Worker.
  - `method_added` vs. `method_enrolled`: `method_added` wird direkt beim Bestätigen geschrieben (Login-Setup in `TwoFactorCompletion` mit Request-IP, Profil im Manager ohne IP), immer ohne Weg, und ist das fachliche Ereignis „Methode hinzugefügt“; `method_enrolled` ist die Audit-Zeile des Notifiers für jede neu bestätigte Methode (Login-Setup und Profil), gebildet aus der gespeicherten Zeile mit Weg und IP, und wird auch bei abgeschalteter Mail geschrieben.
  - `warning`: fehlgeschlagener zweiter Faktor, Recovery-Code genutzt, Reset (UI/CLI, mit Auslöser), Service-Konto-Flag gesetzt oder entfernt, Challenge wegen zu vieler Fehlversuche verworfen.
  - `error`: technische Fehler, etwa ein Secret, das sich nicht entschlüsseln lässt, oder ein fehlgeschlagener Mailversand (`enrolment_mail_failed` nur mit User-ID und Grund bzw. Exception-Klasse, ohne E-Mail-Adresse).
  - MuckiLog bildet `alert` auf WARNING und `notice` auf INFO ab. Diese beiden Level werden deshalb nicht verwendet.
- **Niemals loggen:** TOTP-Secrets, Codes (TOTP, E-Mail, Recovery), Device-Tokens, Challenge-Tokens, Passwörter und WebAuthn-Rohdaten. Hintergrund: Logs sind im Admin für jeden mit `muwa_log_viewer:read` lesbar.
- **Fehler im Logging:** Logging darf den Login nie abbrechen. Ist MuckiLog nicht installiert, landen die Einträge über den normalen Monolog-Logger im Standard-Log. Ist MuckiLog installiert, aber deaktiviert, wird nichts geschrieben. Das ist bekanntes MuckiLog-Verhalten und wird in der README erwähnt.
- **E-Mail-Benachrichtigung** über MuckiLog (Context-Index 2, `setup`) ist kein Teil von Stufe 1.

### 5.11 Lieferstufen

Ein gemeinsames Design, geliefert in drei Stufen. Jede Stufe ist einzeln nutzbar und releasefähig. Der erste Umsetzungsplan deckt nur Stufe 1 im Detail ab, Stufe 2 und 3 bekommen jeweils einen eigenen Plan und eigene Migrationen (Claude's call).

1. **Kern + TOTP:**
   - Grants, Challenge, Richtlinie und Frist,
   - Recovery-Codes, Gerät merken, Reset über UI und CLI, Logging,
   - Login-/Profil-/Benutzer-UI, TOTP.
2. **E-Mail-Code.**
3. **Passkeys.**

### 5.12 Technische Fallen im Core (für den Plan)

- `ClientRepository::validateClient` lässt `client_id=administration` nur für die Grants `password` und `refresh_token` zu. Der `mucki_2fa`-Grant muss die Client-Validierung selbst passend lösen.
- `ScopeRepository::finalizeScopes` vergibt die Scope `write` nur bei `password`/`authorization_code` und entfernt `user-verified` bei allen anderen Grants. Der `mucki_2fa`-Grant muss die Scopes aus der Challenge selbst übernehmen, sonst entsteht ein Token ohne `write`.
- Für den Password-Grant gilt: Fällt die Challenge-Antwort weg, verhält er sich exakt wie der Core-Grant.

### 5.13 Kompatibilität Shopware 6.6 / 6.7 und PHP 8.3–8.5 (Vorgabe des Users)

**Unterstützte Matrix:**
- Shopware 6.6 läuft mit PHP 8.3 und 8.4. Der Core von 6.6 erlaubt höchstens PHP 8.4 (`~8.2 || ~8.3 || ~8.4`), deshalb gibt es diese Kombination mit PHP 8.5 nicht.
- Shopware 6.7 läuft mit PHP 8.3, 8.4 und 8.5.
- Das Plugin nutzt nur Sprachmerkmale bis PHP 8.3 und keine in 8.4/8.5 deprecateten APIs.

**Gefundene Unterschiede (geprüft gegen 6.6.10.5 und 6.7.17.0):**

| Thema | 6.6 | 6.7 | Folge für das Plugin |
|---|---|---|---|
| Grant-Registrierung | `ApiAuthenticationListener::setupOAuth` (`kernel.request`, Prio 128) erzeugt die Grants inline per `enableGrantType` | gleicher Listener, Grants über `GrantTypeFactory` | Das Ersetzen des `password`-Grants über einen eigenen Subscriber mit Prio < 128 funktioniert in beiden Versionen gleich. |
| Password-Grant | `League\…\PasswordGrant` direkt | `ShopwarePasswordGrantType` (ruft zusätzlich `UserService::removeExternalToken`) | Der eigene Grant erweitert `PasswordGrant`. Nur unter 6.7, also wenn `Shopware\Core\Framework\Sso\UserService\UserService` existiert, ruft er zusätzlich `removeExternalToken` auf. Dafür gibt es einen versionsabhängigen Adapter. |
| SSO (`Framework/Sso`) | gibt es nicht | vorhanden | Die Ausnahme aus §2 betrifft nur 6.7. Der Auth-Code-Grant ist kein SSO, siehe Approve-Absatz. |
| `league/oauth2-server` | 8.5 | 9.5 | Überschriebene Methoden müssen mit beiden Signaturen kompatibel sein, also Parametertypen nicht enger und Rückgabetypen nur hinzufügen, wo die Basis keine hat. Abgesichert wird das durch die CI-Matrix. |
| `ClientRepository` / `ScopeRepository` | `administration` nur für `password`/`refresh_token`, `write` nur bei `password` | dasselbe (+ `authorization_code`) | Die Fallen aus §5.12 gelten für beide Versionen. |
| Symfony | 7.2 | 7.4 | Abhängigkeiten (`otphp`, `webauthn-lib`, QR-Bibliothek) werden so gewählt, dass sie mit beiden Versionen auflösbar sind. Stufe 1: `spomky-labs/otphp ^11.4` (nicht ^11.3: `withLabel()`/`withIssuer()` gibt es erst ab 11.4) und `bacon/bacon-qr-code ^3.0`, beide in 6.6.10.5 und 6.7.17 auflösbar (Task 14). |
| Admin | Vue 3 (Compat), ältere `sw-*`-Komponenten | Vue 3, Meteor-Komponenten, teils andere Twig-Blöcke | Pro Shopware-Version wird ein eigenes Admin-Bundle gebaut, oder der Code bleibt auf Komponenten und Blöcke beschränkt, die es in beiden Versionen gibt. Was davon, entscheidet der Builder nach einem Spike. Die Overrides von Login, Profil und Benutzerdetail werden in beiden Versionen geprüft. |

**Administration: Shopware-Admin ODER `muckiware/master` (entschieden vom User, Weg 1):**
- `composer.json` verlangt nur `shopware/core`. `shopware/administration` und `muckiware/master` stehen unter `suggest`. Composer kennt kein ODER zwischen Paketen, und eine `provide`-Lösung im master-Repo wurde bewusst verworfen.
- Ohne installierte Administration greift der serverseitige Schutz trotzdem: Password-Grant, `mucki_2fa`-Grant und die Admin-API-Routen funktionieren. Nur die Oberfläche fehlt. Die README dokumentiert das.
- `muckiware/master` (geprüft: 0.2.0.2 in `muckidrive`) ersetzt `shopware/administration` auf Basis von 6.7 (`shopware/core ~6.7`) und baut Plugins per Vite. `sw-login-login`, `login.service.ts`, `sw-profile-index` und `sw-users-permissions-user-detail` gibt es dort mit denselben Namen, der Inhalt weicht aber ab, z. B. fehlen SSO-Logout und Token-Refresh-Subscriber. Die Admin-Erweiterungen dürfen sich deshalb nur auf Bausteine stützen, die es in Shopware-Admin 6.6, 6.7 und master gibt. Der Spike aus der Admin-Zeile oben prüft master mit.
- Gültige Kombinationen: 6.6 + Shopware-Admin, 6.7 + Shopware-Admin, 6.7 + master.

**Tests:** CI-Matrix mit 6.6 × PHP 8.3/8.4 und 6.7 × PHP 8.3/8.4/8.5. Unit-Tests laufen in allen Kombinationen, die Integrationstests für den Token-Endpunkt mindestens auf 6.6/8.4 und 6.7/8.5. Lokal stehen `sw66` (6.6.10.5), `sw67` (6.7.17.0) und `muckidrive` (6.7 + master) zur Verfügung. Die Admin-Oberfläche wird in allen drei manuell geprüft.

## 6. Dem Builder überlassen

- Genaue Klassen- und Dateistruktur, Service-Namen.
- Konkrete Rate-Limit-Werte und Implementierung.
- QR-Code-Bibliothek, z. B. `endroid/qr-code` oder `bacon/bacon-qr-code` (`spomky-labs/otphp` liefert nur die URI).
- Ob die Challenge als signiertes JWT oder als zufällige ID mit DB-Zeile umgesetzt wird. Einmal-Verwendung und Versuchszähler sind in beiden Fällen Pflicht.
- Design der Login-Schritte im Rahmen des Shopware-Admin-Looks (Meteor-Komponenten).
- Teststrategie im Detail. Mindestens Unit-Tests für die Grants und Methoden-Verifier sowie Integrationstests für den Token-Endpunkt, insbesondere die Anti-Ziel-Fälle aus §2.

## 7. Offene Punkte

Keine. Builder-Check am 31.12.2026 durchgeführt, Rückfragen eingearbeitet.
