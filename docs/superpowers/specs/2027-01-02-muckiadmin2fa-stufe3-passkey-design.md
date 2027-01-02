# MuckiAdmin2FA – Stufe 3: Passkeys (Design)

Stand: 02.01.2027 · Baut auf Stufe 1 (v0.1.2), Stufe 2 (v0.2.0), der Basis-Spec `2026-12-31-muckiadmin2fa-design.md` und
der Stufe-2-Spec `2027-01-01-muckiadmin2fa-stufe2-email-design.md` auf; was hier nicht steht, gilt von dort unverändert
(Challenge, Lockout, Richtlinie, Frist, Recovery-Codes, Gerät merken, Logging, Audit, Betreiber-Gate, R26 „nutzbar ≠
eingerichtet“). Ziel: Shopware 6.6 und 6.7, PHP 8.3–8.5, Administration `shopware/administration` oder `muckiware/master`.
Version 0.3.0.

## 1. Absicht und Warum

Admins sollen sich **mit einem Passkey statt mit dem Passwort** anmelden können (vom User: „Passkey soll das reguläre
Passwort ersetzen“). Ein Passkey mit Geräteprüfung (Fingerabdruck, Face ID, Geräte-PIN) ist Besitz + Wissen/Biometrie in
einem und phishing-fest: Er ersetzt auf diesem Weg Passwort **und** zweiten Faktor. Das Passwort bleibt als Rückfallweg
gültig (vom User gewählt: Variante A, „Passkey als zusätzlicher Weg“).

## 2. Ziele, Nicht-Ziele, Anti-Ziele

**Ziele**
- Login ohne Passwort: Button „Mit Passkey anmelden“ auf der Login-Seite, ohne Benutzernamen (discoverable credential),
  plus Passkey-Vorschlag im Feld Benutzername (Autofill/Conditional UI), wo der Browser es kann.
- Passkey zusätzlich als zweiter Faktor nach dem Passwort (Methode `passkey` in der Methodenliste der Challenge).
- „Mit Passkey bestätigen“ überall, wo Shopware oder das Plugin das Passwort erneut abfragt (`sw-verify-user-modal`),
  und im Inaktivitäts-Dialog.
- Verwaltung im Profil (anlegen, benennen, zuletzt genutzt, löschen; mehrere pro User), Anzeige für Admins, Reset
  entfernt Passkeys mit.

**Nicht-Ziele**
- Kein Sperren des Passwort-Logins für Passkey-User („nur Passkey“). Kann später als Betreiber-Schalter kommen
  (Variante B aus dem Gespräch); diese Stufe darf das nicht verbauen.
- Keine Attestation-Prüfung (kein Nachweis des Geräteherstellers, keine Hersteller-Whitelist).
- Keine Passkeys für API-Integrationen, Storefront-Kunden oder SSO-User (6.7 SSO bleibt Ausnahme wie bisher).
- Kein Passkey-Login über mehrere Domains mit einem Schlüssel (Related Origins).

**Anti-Ziele** (Fehlschlag, auch wenn es technisch funktioniert)
- Ein Passkey-User kann sein Profil nicht speichern oder keine User verwalten, weil ein Core-Dialog nur das Passwort kennt.
- Ein Passkey ohne Geräteprüfung (nur „Berührung“) öffnet den Admin ohne Passwort.
- Die unauthentifizierte Login-Route lässt sich zum Füllen der Datenbank missbrauchen.
- Ein Passkey-Login umgeht Sperren, die ein Admin bewusst gesetzt hat (Reset), oder loggt Rohdaten der Zeremonie.

## 3. Entscheidungen

### 3.1 Bibliothek (vom User gewählt: `lbuchs/webauthn`)
- `lbuchs/webauthn ^2.2` (MIT, `php >=8.0`, keine Abhängigkeiten, braucht `ext-openssl`). Abweichung von der Basis-Spec
  (`web-auth/webauthn-lib`): deren Abhängigkeiten (`symfony/uid`, phpdocumentor, cbor/cose/pki, brick/math in
  abweichenden Versionen) sind in 6.6 nicht vorhanden bzw. kollidieren mit der Mini-Vendor-Regel „kein `symfony/*` im ZIP“.
- Die Bibliothek wird hinter einem eigenen Interface gekapselt (`PasskeyVerifier` o. ä.), wie `CodeTransport` in Stufe 2:
  Unit-Tests ersetzen sie, ein späterer Bibliothekswechsel betrifft nur den Adapter.
- Was wir selbst absichern und eigens testen (die Bibliothek ist hier weniger streng): erlaubte Origins (exakt
  `https://<Host der Admin-Anfrage>`, kein Subdomain-Match), Geräteprüfung (UV-Flag) je nach Zweck (3.3),
  Signaturzähler (3.6), Credential gehört zum erwarteten User, Challenge einmalig und nicht abgelaufen.
- Mini-Vendor: `lbuchs/webauthn` wird ins Release-ZIP gebündelt; Smoke-Test (`.github/scripts/vendor-smoke.sh`) um eine
  Assertion-Prüfung mit einem Test-Schlüssel erweitern; `composer.json` `ext-openssl`.

### 3.2 Ein Passkey, drei Einsätze (Claude's call)
Jeder Passkey wird als **discoverable credential mit Pflicht-Geräteprüfung** registriert (`residentKey: required`,
`userVerification: required`, `attestation: none`). So taugt jeder registrierte Passkey für alle drei Einsätze; es gibt
keine zwei Sorten Schlüssel. Folge: ein Sicherheitsschlüssel ohne PIN/Biometrie kann nicht registriert werden
(YubiKey 5 mit gesetzter FIDO2-PIN geht).

| Einsatz | Start | Geräteprüfung | Ergebnis |
|---|---|---|---|
| Login ohne Passwort | Login-Seite, Button/Autofill | Pflicht (UV=1) | Tokens (wie Passwort + 2FA) |
| Zweiter Faktor | 401 `mucki_2fa_required`, Methode `passkey` | Pflicht (UV=1), Claude's call: einheitlich | Tokens über `mucki_2fa` |
| Bestätigen | `sw-verify-user-modal`, Inaktivitäts-Dialog | Pflicht (UV=1) | Token mit Scope `user-verified` |

### 3.3 Login ohne Passwort
- Neuer Grant `mucki_passkey` (registriert über `GrantRegistrar` wie `mucki_2fa`; Client `administration`; Scopes
  werden **als `password`** finalisiert, damit `write`, `admin` und – wenn angefordert – `user-verified` erhalten bleiben;
  Vorbild: 6.7 `ShopwareGrantType` gibt `user-verified` nach frischer IdP-Anmeldung).
- Optionen-Route ohne Login: `POST /api/_action/mucki-admin-2fa/passkey/login-options` → `{publicKey: {challenge,
  rpId, timeout, userVerification: "required", allowCredentials: []}, ticket}`.
- **Zustandslos bis zum Erfolg** (Claude's call, gegen DB-Spam): `ticket` = Challenge-Bytes + Ablauf + Zweck + rpId,
  per HMAC mit einem aus `APP_SECRET` abgeleiteten Schlüssel signiert (Gültigkeit 300 s). Die Route schreibt nichts in die
  Datenbank. Erst der Grant prüft Signatur/Ablauf und verbraucht das Ticket **einmalig** (Hash in einer kleinen Tabelle
  mit Unique-Key, Ablauf-Aufräumen), damit eine abgefangene Assertion nicht zweimal Tokens bringt.
- Grant-Parameter: `ticket`, `credential_id`, `client_data_json`, `authenticator_data`, `signature`, `user_handle`
  (base64url). Ablauf: Ticket prüfen → Credential über `credential_id` + aktuellen rpId finden → User aus dem Credential
  (muss zu `user_handle` passen) → Assertion prüfen (Origin, rpId-Hash, UV=1, Signatur, Zähler) → Ticket verbrauchen →
  Gates (3.4) → Tokens. Fehler: 400 `invalid_grant` ohne Detail, welcher Schritt scheiterte (Log hat den Grund).
- Autofill: Die Login-Seite holt beim Laden Optionen und startet `navigator.credentials.get({mediation: "conditional"})`,
  wenn `PublicKeyCredential.isConditionalMediationAvailable()` true ist; `autocomplete="username webauthn"` am Feld
  Benutzername (6.6: über `helper/code-input-attributes.js`-Weg, weil `mt-text-field` dort kein `autocomplete` kennt).

### 3.4 Gates für den Passkey-Login (Claude's call)
- `passkey` nicht in `enabledMethods` (Claude's call nach Builder-Check): Abgeschaltet ist **jeder Einsatz, der das
  Passwort ersetzt** – Login ohne Passwort, „Mit Passkey bestätigen“ und Inaktivitäts-Button. Keine Buttons; die
  Optionen-Routen (`passkey/login-options`, `me/passkey/verify-options`) antworten 403
  `MUCKI_ADMIN_2FA__METHOD_NOT_ALLOWED`, der Grant `mucki_passkey` lehnt mit `invalid_grant` ab. Neue Einrichtungen
  sind gesperrt (Betreiber-Gate). Vorhandene Passkeys bleiben gespeichert und als **zweiter Faktor** nach dem Passwort
  nutzbar (wie TOTP/E-Mail: Abschalten blockiert nur Neues, sperrt niemanden aus). Bestätigen geht dann mit Passwort.
- Unabhängig von der Richtlinie (`off`/`optional`/`required`): Der Passkey-Login ist ein eigener Anmeldeweg.
- Ausnahme-User (Service-Accounts) dürfen Passkeys nutzen.
- Lockout (Fehlversuche beim zweiten Faktor) sperrt den Passkey-Login **nicht**: Die Sperre schützt gegen das Raten von
  Codes durch jemanden, der das Passwort kennt; ein Passkey lässt sich nicht raten, und der echte User soll gerade dann
  hineinkommen. Der Passkey-Login setzt die Fehlversuche nicht zurück.
- Admin-Reset löscht alle Passkeys des Users (wie die anderen Methoden).
- Core-OAuth-Limiter: Der Grant kennt keinen Benutzernamen; eigene Begrenzung nicht nötig, weil jeder Versuch eine
  gültige Signatur eines registrierten Schlüssels braucht. Fehlversuche werden geloggt.
- 6.7: wie beim Passwort-Grant die externe Token-Bereinigung (`ExternalTokenRemover`) ausführen.

### 3.5 Passkey als zweiter Faktor
- `passkey` in `IMPLEMENTED_METHODS`; `UsableMethods` behandelt Passkeys immer als nutzbar (kein `APP_SECRET`-Bezug,
  der öffentliche Schlüssel ist nicht verschlüsselt), aber nur für den aktuellen rpId: Ein Passkey eines anderen Hosts ist
  für diese Anmeldung nicht nutzbar, zählt aber als eingerichtet (R26-Logik: „eingerichtet, nicht angeboten“).
- 401 `mucki_2fa_required` bekommt bei angebotenem `passkey` das Feld `passkey_options` (`publicKey` wie 3.3, aber
  `allowCredentials` = Passkeys des Users für diesen Host). Die WebAuthn-Challenge wird an die Login-Challenge gebunden
  (neue Spalte an `mucki_admin_2fa_challenge`, vgl. Basis-Spec §6).
- Grant `mucki_2fa` mit `method=passkey` und den Assertion-Feldern aus 3.3; `FactorVerifier` reserviert wie bei den
  anderen Methoden vorher einen Versuch (hartes Limit 5, Lockout wie gehabt).
- Pflicht-Einrichtung beim Login (`setup_required`) bietet Passkey **nicht** an (Claude's call): Die Einrichtung läuft im
  Profil mit bestätigter Sitzung (3.7). `SetupMethodOffer` bleibt TOTP/E-Mail.

### 3.6 Signaturzähler (Claude's call)
- Gespeicherter Zähler > 0 und neuer Zähler ≤ gespeichertem → Anmeldung abgelehnt, Log `passkey_counter_mismatch`
  (möglicher geklonter Schlüssel). Zähler 0/0 (Plattform-Passkeys zählen oft nicht) ist erlaubt.
- Nach Erfolg: Zähler und `last_used_at` per bedingtem UPDATE speichern.

### 3.7 Einrichtung und Verwaltung
- Nur im Profil, mit Token `user-verified` (Passwort oder Passkey bestätigt, wie die anderen Methoden über
  `sw-verify-user-modal`). Routen (Claude's call, Stil wie Stufe 2): `POST me/passkey` → Registrierungsoptionen
  (`excludeCredentials` = vorhandene Passkeys des Users für den Host; Challenge als Pending-Methode mit Ablauf 300 s) und
  `POST me/passkey/{id}/confirm` mit Attestation + Name → bestätigt. Betreiber-Gate `EnrolmentGate::assertCanEnrol`.
- Name: Pflichtfeld beim Bestätigen, max. 64 Zeichen, Vorschlag aus Browser/Plattform („Passkey – Chrome auf macOS“);
  umbenennen im Profil (`PATCH me/passkey/{id}`).
- Maximal 10 Passkeys pro User (Claude's call).
- Erster eingerichteter Faktor (keine nutzbare bestätigte Methode) → Recovery-Codes wie gehabt; Enrolment-Audit und
  Mail `method_enrolled` wie gehabt (IP, User-Agent, Quelle).
- Löschen über die bestehende Methoden-Löschung; „letzte Methode“-Regeln gelten (Recovery-Codes/Geräte weg).
- Admin-Sicht: User-Karte listet Passkeys (Name, Host, angelegt, zuletzt genutzt); `users/status.types` enthält `passkey`;
  CLI `status` zeigt die Anzahl.

### 3.8 Bestätigen mit Passkey (`user-verified`)
- Override von `sw-verify-user-modal` (eine Stelle für Profil, User, Rollen, Listen, Plugin-Reset/-Ausnahme, 6.6 auch
  First-Run-Wizard): Button „Mit Passkey bestätigen“ neben dem Passwortfeld, nur wenn der angemeldete User einen
  nutzbaren Passkey hat. Ergebnis wie beim Passwort: Token mit `user-verified`, dann das bestehende `verified`-Event.
- Optionen-Route mit Login: `POST me/passkey/verify-options` → `allowCredentials` = Passkeys **des angemeldeten Users**;
  Grant `mucki_passkey` mit `scope: user-verified` akzeptiert nur ein Credential dieses Users (Bearer-Abgleich wie beim
  Passwort-Grant, `bearerUserId`). Ein fremder Passkey ergibt keinen Token.
- Inaktivitäts-Dialog (`sw-inactivity-login`, Claude's call nach Builder-Check): Button „Mit Passkey fortfahren“ nutzt
  die normalen Login-Optionen ohne Benutzernamen (3.3, keine neue Route, kein Nachschlagen Benutzername → Credentials
  ohne Login). Der Grant gibt Tokens für den User, dem der Passkey gehört – das ist dieselbe Anmeldung wie auf der
  Login-Seite, serverseitig also nichts zusätzlich zu erzwingen. Der Client vergleicht den User aus der Token-Antwort
  (neues Feld `mucki_2fa_user` = Benutzername, nur bei `mucki_passkey`) mit `lastKnownUser`: gleich → Sitzung läuft
  weiter; anders → kein Weiterarbeiten im Zustand des anderen Users, sondern voller Neustart der Administration
  (Weiterleitung auf das Dashboard mit den neuen Tokens).

### 3.9 Domain-Bindung (Claude's call)
- rpId = Host der aktuellen Admin-Anfrage (`Request::getHost()`), erwartete Origin = `https://` + Host (+ Port, falls
  nicht Standard). Nur HTTPS (WebAuthn braucht einen sicheren Kontext); ohne HTTPS gibt es keinen Passkey-Button und
  die Routen antworten 400 mit eigenem Code.
- Reverse Proxy / TLS am Load Balancer (Claude's call nach Builder-Check): Quelle ist allein die Symfony-Request
  (`getHost()`, `isSecure()`, `getPort()`); dafür muss der Shop `trusted_proxies`/`trusted_headers` korrekt gesetzt
  haben – das braucht Shopware für richtige URLs ohnehin. Kein Rückgriff auf `APP_URL` und keine eigene Host-Einstellung
  (ein späterer Quellenwechsel würde gespeicherte Passkeys unbrauchbar machen). README: Voraussetzung und Symptom
  („kein Passkey-Button trotz HTTPS“ → Proxy-Konfiguration prüfen).
- Der rpId wird je Passkey gespeichert; angeboten werden nur Passkeys des aktuellen Hosts. Staging/Prod/Zweitdomain
  brauchen je einen eigenen Passkey (README).
- Der Host wird gegen die vertrauenswürdigen Hosts von Symfony geprüft, wenn konfiguriert (`trusted_hosts`); sonst gilt
  die Origin-Prüfung der Assertion als Schutz (der Browser signiert die echte Origin).

## 4. Ablauf und Schnittstellen

```
Login ohne Passwort
  POST _action/mucki-admin-2fa/passkey/login-options           (ohne Login) → {publicKey, ticket}
  navigator.credentials.get(publicKey)                           → Assertion (UV)
  POST oauth/token {grant_type: mucki_passkey, client_id: administration, scope: write,
                    ticket, credential_id, client_data_json, authenticator_data, signature, user_handle}
                                                                 → Tokens | 400 invalid_grant

Zweiter Faktor
  POST oauth/token (password) → 401 {methods: [..., "passkey"], passkey_options, ...}
  POST oauth/token {grant_type: mucki_2fa, challenge, method: passkey, credential_id, ...}

Bestätigen
  POST me/passkey/verify-options (Bearer)                        → {publicKey, ticket}
  POST oauth/token {grant_type: mucki_passkey, scope: user-verified, ...} (Bearer als Hinweis)

Einrichtung (Bearer user-verified)
  POST me/passkey → {id, publicKey (creation options)}
  navigator.credentials.create(publicKey)
  POST me/passkey/{id}/confirm {name, client_data_json, attestation_object, transports}
  PATCH me/passkey/{id} {name}
```
Fehlercodes wie Stufe 2 als `ManagementException` (`MUCKI_ADMIN_2FA__*`), OAuth-Fehler als `invalid_grant`.

## 5. Oberfläche

```
Login-Seite                              2FA-Schritt (Methode Passkey)
┌ Melde Dich bei Shopware an ─────┐      ┌ Zwei-Faktor-Authentifizierung ─┐
│ Benutzername [        ] (🔑)    │      │ Bestätige mit Deinem Passkey.  │
│ Passwort     [        ]         │      │ [ 🔑 Passkey verwenden ]        │
│ [ Anmelden ]                    │      │ Andere Methode · Recovery-Code │
│ ─────────── oder ───────────    │      └────────────────────────────────┘
│ [ 🔑 Mit Passkey anmelden ]     │
└─────────────────────────────────┘
```
- Login-Seite: Button nur, wenn `passkey` aktiviert, HTTPS und `window.PublicKeyCredential` vorhanden (Server liefert die
  Aktivierung über den bestehenden Login-Loader aus, ohne Userbezug).
- 2FA-Schritt: Methode „Passkey“ in der Auswahl; Start per Button (Safari verlangt eine Nutzergeste). Abbruch im Browser
  (`NotAllowedError`) → Hinweis, erneut versuchen oder andere Methode.
- Profil: Bereich „Passkeys“ mit Liste (Name, Host, angelegt, zuletzt genutzt), „Passkey hinzufügen“, Umbenennen,
  Löschen; Hinweis bei Passkeys anderer Hosts („gilt für admin.example.com“).
- `sw-verify-user-modal`: Button unter dem Passwortfeld. Inaktivitäts-Dialog: Button.
- Snippets de-DE/en-GB.

## 6. Daten

- Methoden-Zeile wie bisher (`mucki_admin_2fa_method`, `type = passkey`, `name`, `confirmed_at`, `last_used_at`);
  `secret` bleibt leer bzw. ein Platzhalter.
- Neue Tabelle `mucki_admin_2fa_passkey` (Claude's call): `method_id` (PK, FK → method, CASCADE), `user_id` (FK user,
  CASCADE), `credential_id` (VARBINARY, Unique zusammen mit `rp_id`), `public_key` (PEM), `rp_id`, `sign_count`, `aaguid`,
  `transports` (JSON), `created_at`, `updated_at`. Nicht verschlüsselt: öffentlicher Schlüssel, kein Geheimnis.
- `mucki_admin_2fa_challenge`: Spalte für die WebAuthn-Challenge (2FA-Einsatz und Pending-Registrierung).
- Neue Tabelle für verbrauchte Tickets (`ticket_hash` CHAR(64) Unique, `expires_at`), Aufräumen abgelaufener Zeilen.
- Alle Tabellen mit Uninstall ohne „Daten behalten“ entfernen; Migrationen nur additiv.

## 7. Logging (MuckiLog-Konvention, Kontext `['muwa','admin2fa']`)

Neue Einträge: `passkey_login` (User, Credential-Kurzname/Method-ID, Host), `passkey_login_failed` (Grund: ticket,
unknown_credential, user_mismatch, signature, user_verification, counter, not_allowed; ohne Rohdaten),
`passkey_counter_mismatch`, `passkey_verified` (Bestätigung). Bestehend: `method_enrolled`, `method_removed`.
Niemals loggen: Challenge, Ticket, clientDataJSON, authenticatorData, Signatur, Attestation, Credential-ID im Klartext
(höchstens gekürzter Hash).

## 8. Tests und Kompatibilität

- Unit: Adapter-Interface mit Fake; eigene Prüfungen (Origin, UV, Zähler, User-Bindung, Ticket einmalig/abgelaufen/
  manipuliert) je mit Negativtest.
- Integration: echte Assertions mit einem Software-Authenticator in den Tests (ES256-Schlüssel per OpenSSL,
  clientDataJSON/authenticatorData selbst gebaut, Attestation `none` mit minimalem CBOR-Encoder nur in `tests/`).
  Grant `mucki_passkey` (Erfolg, jeder Ablehnungsgrund, `user-verified` nur mit passendem Bearer), `mucki_2fa` mit
  Passkey, Einrichtung, Reset, Gates.
- Browser: Playwright mit virtuellem Authenticator (CDP `WebAuthn.addVirtualAuthenticator`, `hasResidentKey`,
  `hasUserVerification`, `isUserVerified`) in 6.6 und 6.7: Login-Button, Autofill, 2FA-Schritt, Bestätigen im
  User-Dialog, Einrichtung/Löschen im Profil, Inaktivitäts-Dialog.
- CI/Release: bestehende Matrix; Smoke-Test des gebündelten `lbuchs/webauthn`; Release-Archiv-Test um die Klasse erweitern.

## 9. Approaches (im Gespräch gewählt)

1. **Rolle des Passkeys:** A) zusätzlicher Weg neben Passwort + 2FA, mit „Mit Passkey bestätigen“ (**gewählt**);
   B) Passkey ersetzt das Passwort hart (Passwort-Login gesperrt, alle Dialoge und Wiederherstellung ohne Passwort).
   B wäre die stärkere Sicherheitswirkung, bräuchte aber Umbauten an allen Passwort-Dialogen und einen passwortlosen
   Wiederherstellungsweg; als späterer Betreiber-Schalter möglich.
2. **Bibliothek:** 1) `web-auth/webauthn-lib` (Referenz, aber Abhängigkeiten in 6.6 fehlen/kollidieren mit dem ZIP);
   2) `lbuchs/webauthn` (**gewählt**: keine Abhängigkeiten, eigene Prüfungen ergänzt und getestet); 3) eigene
   Minimal-Prüfung (verworfen: handgeschriebener Krypto-/CBOR-Code).

## 10. Dem Builder überlassen

- Klassen-/Dateischnitt, Namen der Services (Interface-Name `PasskeyVerifier` ist ein Vorschlag).
- Genaue Route-Namen, Snippet-Texte, Icons.
- Aufräum-Zeitpunkt für Tickets und abgelaufene Pending-Passkeys (vorhandener Mechanismus für Stale-Pending reicht).
- Ob der Login-Loader die Passkey-Aktivierung als Twig-Variable oder über eine kleine öffentliche Route liefert.
