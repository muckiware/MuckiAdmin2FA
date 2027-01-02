# MuckiAdmin2FA – Stufe 2: Code per E-Mail (Design)

Stand: 01.01.2027 · Baut auf Stufe 1 (v0.1.2) und der Basis-Spec `2026-12-31-muckiadmin2fa-design.md` auf; was hier nicht
steht, gilt von dort unverändert (Challenge, Lockout, Richtlinie, Frist, Recovery-Codes, Gerät merken, Logging, Audit).
Ziel: Shopware 6.6 und 6.7, PHP 8.3–8.5, Administration `shopware/administration` oder `muckiware/master`.

## 1. Absicht und Warum

Admins sollen als zweiten Faktor einen 6-stelligen Code an ihre Admin-E-Mail-Adresse bekommen können, statt oder neben
der Authenticator-App. Das Warum bleibt das des Gesamtprojekts: mehr Sicherheit und mehr Akzeptanz bei Admins. E-Mail
senkt die Hürde für Admins ohne Smartphone oder Authenticator-App und ist ein Ausweg bei verlorenem Handy.

## 2. Ziele, Nicht-Ziele, Anti-Ziele

**Ziele**
- Neue Methode `email` (der Enum-Fall `MethodType::Email` existiert schon) für Login, Einrichtung im Profil und – wenn
  erlaubt – Pflicht-Einrichtung beim Login.
- Der Code kommt **sofort** an, auch wenn im Shop kein Message-Worker läuft.
- Der Betreiber entscheidet, ob E-Mail die einzige Methode eines Admins sein darf.

**Nicht-Ziele**
- Kein SMS- oder Messenger-Versand, keine Magic Links (Klick-zum-Anmelden).
- Keine frei wählbare Zieladresse: Ziel ist immer die E-Mail-Adresse des Admin-Users (`user.email`).
- Keine Passkeys (Stufe 3).

**Anti-Ziele** (wäre ein Fehlschlag, auch wenn es technisch funktioniert)
- Ein Admin wartet auf der Login-Seite auf einen Code, der wegen der Mail-Warteschlange nie kommt.
- Ein fehlgeschlagener Versand sperrt einen Admin ohne Hinweis aus.
- Login-Codes landen in Logs, in der BCC-Lieferadresse des Shops oder im Mail-Log von Shopware.
- E-Mail wird stillschweigend zur schwächsten Stelle: Wer das Postfach übernimmt, kann auch das Admin-Passwort
  zurücksetzen (der Passwort-Reset von Shopware geht an dieselbe Adresse). Deshalb ist „nur E-Mail“ standardmäßig aus.

## 3. Entscheidungen

### 3.1 E-Mail als einzige Methode (entschieden vom User: Variante c)
- Neue Einstellung `allowEmailOnly` (bool, Default `false`, Label „E-Mail als einzige Methode erlauben“, Hinweistext zur
  Schwäche: Postfach = Passwort-Reset-Kanal).
- `false`: Die E-Mail-Methode kann nur eingerichtet werden, wenn der User schon eine andere bestätigte Methode hat (in
  Stufe 2: TOTP). Die Pflicht-Einrichtung beim Login (`setup_required`) bietet E-Mail nicht an.
- `true`: E-Mail kann auch als erste/einzige Methode eingerichtet werden, auch über die Setup-Challenge beim Login.
- Umschalten von `true` auf `false` sperrt niemanden aus: Bestehende E-Mail-Methoden bleiben gültig (gleiche Regel wie
  beim Abschalten von Methoden in `enabledMethods`, Basis-Spec §5.3). Die Config weist darauf hin.
- Das Entfernen der vorletzten Methode, sodass nur E-Mail bleibt, ist bei `allowEmailOnly=false` erlaubt (Anti-Ziel
  Aussperren geht vor); die Config-Hilfe nennt das (Claude's call).

### 3.2 Sofortversand (entschieden vom User: Variante A)
- Das Plugin rendert die Code-Mail selbst und übergibt sie **direkt an den Mail-Transport** des Shops, an der
  Messenger-Warteschlange vorbei. Hintergrund: `MailSender` ruft `Symfony\Component\Mailer\Mailer::send()`, und Shopware
  routet `SendEmailMessage` standardmäßig `async`; auf der Login-Seite läuft kein Admin-Worker.
- Bausteine aus dem Core: Mail-Template des eigenen Typs aus der DB (Übersetzung nach Admin-Locale, Rückfall
  Systemsprache, wie die Einrichtungs-Meldung aus Stufe 1), Rendern mit dem Core-Template-Renderer
  (`StringTemplateRenderer`, Autoescape im HTML-Teil wie im Core), Aufbau der `Email` (Absender wie im Core aus
  `core.basicInformation.email` / Shop-Name bzw. Mailer-Einstellungen), Versand über den Symfony-Mailer-Transport
  (`mailer.transports` bzw. das Transport-Interface), nicht über `Mailer`/`MailService`.
- Core-Schalter werden respektiert: `core.mailerSettings.disableDelivery` und (6.7) der Staging-Schalter → kein Versand,
  der Admin bekommt die Meldung „Code konnte nicht gesendet werden“ (kein stilles Verschlucken), Log `warning`.
- **Keine BCC an `core.mailerSettings.deliveryAddress`** für Code-Mails (Claude's call): Die Lieferadresse würde gültige
  Login-Codes mitlesen. Dokumentiert in README und Config-Hinweis.
- Die Mail wird als `sensitive` behandelt; Code und Adresse erscheinen in keinem Log (weder Plugin noch Shopware-Mail-Log).
- **Core-Log bei Versandfehlern abfangen (entschieden vom User: Variante b).** Die Transports aus `mailer.transports`
  werden vom `MailerTransportLoader` mit Event-Dispatcher gebaut; scheitert der Versand, feuert Symfony
  `FailedMessageEvent`, und der Core-`FailedMessageSubscriber` schreibt ins `log_entry` (6.6: komplette `rawMessage`
  mit Code und Adresse; 6.7: mindestens die Empfänger, auch bei `isSensitive()`). Das Plugin markiert seine Code-Mails
  (eigener Header, z. B. `X-Mucki-2FA: code`, der vor dem Versand wieder entfernt bzw. nicht nach außen getragen werden
  muss – Builder prüft, ob der Header beim Empfänger sichtbar wäre, und wählt sonst eine andere Markierung am
  `Email`-Objekt) und registriert einen eigenen Listener auf `FailedMessageEvent` mit höherer Priorität als der
  Core-Subscriber, der **nur für markierte Mails** `stopPropagation()` ruft und selbst `email_code_failed` (nur User-ID,
  Exception-Klasse) loggt. Alle anderen Mails bleiben unberührt. Der Code wird bei Fehlschlag zusätzlich sofort verworfen
  (Hash an der Challenge gelöscht). Drift-Test: Name, Event und Priorität des Core-Subscribers in 6.6 und 6.7.
- Ein Drift-Test (wie Stufe 1) prüft die Core-Stellen, die nachgebildet werden: Signaturen von Renderer/Mail-Aufbau,
  Service-ID des Transports, Config-Keys für Deaktivierung, Staging und Absender, in 6.6 und 6.7.
- Die Einrichtungs-Meldung aus Stufe 1 bleibt beim Core-`MailService` (asynchron ist dort richtig).

### 3.3 Code und Versandgrenzen
- 6 Ziffern aus `random_int`, gültig 10 Minuten, gespeichert als Hash an der Challenge (Basis-Spec §5.5 sieht die Spalte
  vor; Algorithmus: HMAC-SHA256 mit einem aus `APP_SECRET` abgeleiteten Schlüssel, Vergleich zeitkonstant – Claude's call).
- Versand erst, wenn der User im zweiten Schritt „E-Mail“ wählt und „Code senden“ klickt; automatisch, wenn E-Mail die
  einzige bestätigte Methode des Users ist (dann schon bei der 401-Antwort des Password-Grants).
- Erneut senden frühestens nach 60 s; ein neuer Code ersetzt den alten (der alte wird ungültig).
- Höchstens 5 Mails pro Challenge (Claude's call); danach 429 mit Hinweis, den Login neu zu beginnen.
- **Zusätzlich pro User (Claude's call, aus dem Builder-Check):** Jeder richtige Password-Grant erzeugt eine neue
  Challenge und setzt den Core-OAuth-Limiter zurück; ohne User-Grenze ließe sich das Postfach mit Neu-Logins fluten.
  Deshalb gelten auch je User: 60 s Mindestabstand zwischen zwei Code-Mails (über alle Challenges und Zwecke) und
  höchstens 10 Code-Mails pro gleitender Stunde. Gespeichert in `mucki_admin_2fa_user_state` (letzter Versand, Zähler
  mit Fensterbeginn) per bedingtem UPDATE, damit parallele Requests die Grenze nicht überholen. `email_resend_in` und
  `retry_after` nennen den größeren der beiden Werte (Challenge/User). Ein Auto-Versand, den die User-Grenze blockiert,
  liefert `email_sent: false`, `email_error: "throttled"` und `email_resend_in`.
- Prüfen zählt auf dieselben Grenzen wie TOTP: 5 Versuche pro Challenge (vor der Prüfung reserviert), Login-Sperre nach
  10 Fehlversuchen in 15 Minuten. Ein richtiger Code ist einmal verwendbar (bedingtes UPDATE, wie TOTP-Replay).
- Die Challenge selbst bleibt 300 s gültig (Basis-Spec); der Code kann also nie länger leben als seine Challenge. Die
  10 Minuten gelten für Codes der Profil-Einrichtung, deren Einrichtungs-Challenge entsprechend 10 Minuten lebt (Claude's
  call, dem Builder überlassen, ob dafür der `purpose setup` mit eigener Laufzeit genutzt wird).

### 3.4 Einrichtung
- **Profil** (mit Passwort-Bestätigung `user-verified` wie TOTP): Start → Code an `user.email` → Eingabe → Methode
  bestätigt. Damit ist belegt, dass die Adresse dem User gehört. Erste bestätigte Methode erzeugt wie bisher die
  Recovery-Codes.
- **Setup-Challenge beim Login**: nur bei `allowEmailOnly=true`; Ablauf wie im Profil, Berechtigung ist die Challenge.
- Pro User höchstens eine E-Mail-Methode (Claude's call); ein Name ist nicht nötig, Anzeige „E-Mail (t***@lights-on.io)“.
- Die Einrichtungs-Meldung mit Audit (Stufe 1, `method_enrolled`) greift auch hier.
- `enabledMethods` bekommt die Option `email`; Default `["totp","email"]` (Claude's call). Der in Stufe 1 entfallene
  Betreiber-Gate für neue Einrichtungen (nur Methoden aus `enabledMethods`) wird für TOTP und E-Mail wieder eingebaut.
  `Defaults::IMPLEMENTED_METHODS` wird `['totp','email']`.
- **Bestehende Installationen (entschieden vom User: Variante a):** Shops auf 0.1.x haben `["totp"]` gespeichert;
  E-Mail bleibt dort aus, bis der Betreiber sie in `enabledMethods` aktiviert. Kein Update-Schritt ergänzt sie
  (niemand bekommt ungefragt eine schwächere Methode). CHANGELOG und README sagen das deutlich.
- **Einrichtung ohne anbietbare Methode (Claude's call):** Muss ein User einrichten (`setup_required`) und bliebe nach
  `enabledMethods` und `allowEmailOnly` keine Methode übrig (z. B. `enabledMethods=["email"]`, `allowEmailOnly=false`,
  oder leere Auswahl), wird TOTP angeboten: Niemand darf ohne Einrichtungsweg hängen bleiben. Der Rückfall auf
  `IMPLEMENTED_METHODS` in `LoginGate::setupChallenge` wird entsprechend zu „nur TOTP“. Die Config-Hilfe nennt die
  Kombination; eine harte Validierung gibt es nicht.

### 3.5 Adresswechsel (Claude's call)
- Bei der Bestätigung speichert die Methode einen Hash der Adresse (normalisiert: trim + lowercase). Stimmt beim Login
  oder bei der Einrichtung der Hash der aktuellen `user.email` nicht mehr, gilt die E-Mail-Methode als **ungültig**: Sie
  wird beim Login nicht angeboten, im Profil als „deaktiviert – Adresse geändert, bitte neu bestätigen“ gezeigt. Das
  greift unabhängig davon, wie die Adresse geändert wurde (Admin-UI, API, SQL).
- Zusätzlich, best effort: Wird `user.email` über die DAL geändert, bekommt die **alte** Adresse eine Meldung
  („Deine Admin-E-Mail-Adresse wurde geändert; die E-Mail-2FA ist deaktiviert“), über den Core-`MailService`
  (asynchron ok), Vorlage per Migration de/en.
- Ist E-Mail danach die letzte gültige Methode, greift beim nächsten Login die Richtlinie (bei Pflicht: Einrichtung).
  Ein Login nur mit Passwort entsteht dadurch nur bei `optional`, wie bei einem User ohne Methode.

### 3.6 Fehlerfälle
- Versand scheitert (Transport-Fehler, Lieferung deaktiviert, User ohne Adresse): Der Admin sieht im Login-Schritt bzw.
  im Profil eine klare Meldung und kann eine andere Methode oder einen Wiederherstellungscode nutzen. Log `error` nur mit
  User-ID und Grund (Exception-Klasse), nie Adresse oder Code.
- Ein fehlgeschlagener Versand zählt nicht als Fehlversuch und nicht auf die 5 Mails (Claude's call), aber auf die
  60-s-Sperre (verhindert Hämmern auf den SMTP-Server).

## 4. Ablauf und Schnittstellen

**401 `mucki_2fa_required`** (Erweiterung der Payload aus Stufe 1):
- `methods` enthält `email`, wenn der User eine gültige E-Mail-Methode hat (bzw. bei `setup_required` nur, wenn
  `allowEmailOnly`).
- Neu: `email_hint` (maskierte Adresse, z. B. `t***@lights-on.io`) und `email_sent` (`true`, wenn automatisch versendet,
  mit `email_resend_in` Sekunden). Bei fehlgeschlagenem Auto-Versand `email_sent: false` und `email_error: "send_failed"`.

**Code senden** – neue Route ohne Bearer, die Challenge ist die Berechtigung (wie `challenge/totp`):
- `POST /api/_action/mucki-admin-2fa/challenge/email` `{challenge}` → `204` mit `{resend_in}` bzw. `429`
  `mucki_2fa_email_throttled` `{retry_after}` bzw. `503` `mucki_2fa_email_failed`. Reserviert keinen Prüfversuch.
  Fremde, verbrauchte oder abgelaufene Challenges → wie bisher einheitlich `invalid`.

**Prüfen** – bestehender Grant `mucki_2fa` mit `method=email` und `code` (Strings, wie Stufe 1).

**Profil** (`user-verified`): `POST /me/email` (Start, sendet Code) und `POST /me/email/{methodId}/confirm` `{code}`,
Entfernen über die bestehende Methoden-Route. `/me` liefert die E-Mail-Methode mit `valid` und `email_hint`.

**Benutzerverwaltung / CLI**: Status und Badge zählen E-Mail als Methode; `status` zeigt den Typ; Reset löscht sie mit.

## 5. Oberfläche

```
┌ Zweiter Faktor ─────────────────────────┐
│ ( ) Authenticator-App                   │
│ (•) Code per E-Mail an t***@lights…     │
│     [ Code senden ]   erneut in 60 s    │
│ Code: [______]   [ Anmelden ]           │
│ Wiederherstellungscode verwenden        │
└─────────────────────────────────────────┘
```
- Login-Schritt (6.6 Webpack, 6.7/master Vite): Methodenwahl, Sendeknopf mit Countdown, Fehlermeldungen für
  gedrosselt/gescheitert, automatisch versendeter Code ohne Klick. Inaktivitäts-Dialog wie Stufe 1 (Weiterleitung).
- Profil-Tab: „E-Mail-Code hinzufügen“ (nur sichtbar, wenn in `enabledMethods` und – ohne `allowEmailOnly` – schon eine
  andere Methode da ist), Zustand „deaktiviert – Adresse geändert“ mit „Neu bestätigen“.
- Snippets de/en; Admin-JS-Regeln aus Stufe 1 (CLAUDE.md) gelten.

## 6. Daten

Neue Migration (Stufe 1 bleibt unverändert):
- `mucki_admin_2fa_challenge`: `email_code_hash` (CHAR(64) NULL), `email_code_expires_at` (DATETIME(3) NULL),
  `email_send_count` (INT NOT NULL DEFAULT 0), `email_last_sent_at` (DATETIME(3) NULL).
- `mucki_admin_2fa_user_state`: `email_last_sent_at` (DATETIME(3) NULL), `email_window_start` (DATETIME(3) NULL),
  `email_window_count` (INT NOT NULL DEFAULT 0) für die User-Grenzen (§3.3).
- `mucki_admin_2fa_method` (Typ `email`): `secret` bleibt NOT NULL und trägt den verschlüsselten Adress-Hash (Claude's
  call: keine neue Spalte nötig; der Builder darf eine eigene Spalte wählen, wenn das klarer ist).
- Zwei Mail-Template-Typen mit Vorlagen de/en: `mucki_admin_2fa.email_code` und `mucki_admin_2fa.email_changed`;
  Uninstall ohne `keepUserData` entfernt sie (wie Stufe 1).

## 7. Logging (MuckiLog-Konvention, Kontext `['muwa','admin2fa']`)
- `info`: `email_code_sent` (User-ID, Zweck login/setup), `email_method_invalidated` (User-ID, Grund address_changed).
- `warning`: `email_code_throttled`, `email_delivery_disabled`.
- `error`: `email_code_failed` (User-ID, Exception-Klasse).
- Nie: Code, Code-Hash, Adresse, Challenge-Token.

## 8. Tests und Kompatibilität
- Unit: Code-Erzeugung/Hash/Ablauf, Sendegrenzen (60 s, 5), Adress-Hash-Invalidierung, Verifier für `email`,
  LoginGate-Angebot (`allowEmailOnly`, `setup_required`, ungültige Methode), Maskierung.
- Integration: Password-Grant mit Auto-Versand, Senden-Route (204/429/503/invalid), Grant mit E-Mail-Code, Profil-
  Einrichtung, Adresswechsel → Methode ungültig + Meldung an alte Adresse, kein BCC, `disableDelivery` → 503; Mail-Inhalt
  ohne Secrets am fertigen `Email`-Objekt (abgefangen am Transport).
- Drift-Test für die nachgebildeten Core-Stellen und den `FailedMessageSubscriber` (§3.2).
- Versandfehler: Transport wirft → kein `log_entry` mit Code/Adresse (6.6 und 6.7), andere Mails loggen weiter; User-
  Grenzen über mehrere Challenges; Setup-Angebot bei `enabledMethods=["email"]` ohne `allowEmailOnly` → TOTP.
- CI-Matrix und Release-Workflow aus Stufe 1 unverändert; Browser-Check in sw66, sw67, muckidrive.

## 9. Approaches (im Gespräch gewählt)
- Rolle von E-Mail: a) vollwertig, b) nur zusätzlich, **c) Betreiber entscheidet (`allowEmailOnly`, Default aus)** – gewählt,
  weil E-Mail Akzeptanz bringt, die Schwäche (Postfach = Passwort-Reset) aber bewusst freigegeben werden soll.
- Zustellung: **A) eigener Sofortversand am Transport** – gewählt, weil nur so der Code ohne Message-Worker sofort ankommt
  und Fehler beim Admin landen; B) Core-`MailService` asynchron + Worker-Pflicht (sperrt Shops ohne Worker aus);
  C) Core-Mail auf `sync`-Transport zwingen (hängt von der Messenger-Konfiguration des Shops ab).
- Core-Log bei Versandfehlern: a) hinnehmen, **b) eigene Mails per Listener abfangen** – gewählt, c) eigener Transport
  ohne Dispatcher (viel nachgebauter Core).

## 10. Dem Builder überlassen
Klassen- und Dateinamen, Aufteilung der Services, ob die Profil-Einrichtung eine eigene Challenge-Laufzeit bekommt,
Formulierung der Mails und Snippets, konkrete Maskierungsregel (Anfangsbuchstabe + Domain), Einbau in die bestehende
`FactorVerifier`-/`LoginGate`-Struktur.

## 11. Umsetzungsnotizen (Abweichungen)

Stand 0.2.0 (02.01.2027). Die Spec oben bleibt wie freigegeben; wo Code und Spec abweichen, gilt der Code (Rulings im
SDD-Ledger, zusammengefasst in `CLAUDE.md`).

- **`POST /challenge/email`** antwortet `200 {resend_in, email_hint}` statt `204 {resend_in}` (die UI zeigt die
  maskierte Adresse nach dem Versand). Login-Challenge ohne nutzbare E-Mail-Methode bzw. Setup-Challenge, die E-Mail
  nicht anbietet → `400 MUCKI_ADMIN_2FA__INVALID_INPUT`. Unbrauchbare Challenge → `401 MUCKI_ADMIN_2FA__CHALLENGE_<GRUND>`
  wie bei `challenge/totp` (Stufe 1), nicht einheitlich `invalid`.
- **Fehlercodes (R16/R18):** Die Challenge- und Profil-Routen werfen `ManagementException` im Shopware-Fehlerformat:
  `429 MUCKI_ADMIN_2FA__EMAIL_THROTTLED` mit `errors[0].meta.retry_after` (0 = Challenge erschöpft, neu anmelden),
  `503 MUCKI_ADMIN_2FA__EMAIL_FAILED`, `403 MUCKI_ADMIN_2FA__METHOD_NOT_ALLOWED` (Betreiber-Gate). Die Namen
  `mucki_2fa_email_throttled`/`_failed` aus §4 werden nicht verwendet (`mucki_2fa_*` bleibt der OAuth-Payload
  vorbehalten). Kein `Retry-After`-Header: Der Core reicht Header nur bei OAuth-Exceptions durch.
- **`/me`:** je Methode `usable` statt `valid`, bei E-Mail-Methoden `emailHint` (camelCase, maskierte *aktuelle*
  Adresse) statt `email_hint`; zusätzlich `emailSetupAllowed` auf oberster Ebene. `configured` zählt nur nutzbare
  Methoden. `users/status` liefert zusätzlich `types` (nutzbare Methodentypen).
- **Profil-Routen:** zusätzlich `POST /me/email/{methodId}/resend` → `{resendIn}`. `POST /me/email` →
  `{methodId, emailHint, resendIn}`, `POST /me/email/{methodId}/confirm` `{code}` → `{recoveryCodes}`. Die
  Profil-Einrichtung nutzt eine eigene Challenge mit Zweck `profile` und 600 s Laufzeit; sie wird nur von der
  Confirm-Route geprüft, der Grant `mucki_2fa` lehnt sie ab (R14). Beim Bestätigen muss die Adresse noch dieselbe sein.
  „Neu bestätigen“ nach Adresswechsel ist ein normaler Start; die unbrauchbare alte Methode wird erst nach erfolgreichem
  Versand des neuen Codes gelöscht (R20/R21).
- **Neuer Audit-Fall `email_change_mail_failed`** (error, R23): Fehler der Adresswechsel-Meldung, getrennt von
  `email_code_failed` (Code-Mail). §7 ist damit um diesen Fall erweitert.
- **Markierung der Code-Mails:** eigene Klasse `TwoFactorCodeEmail` (erbt direkt von Symfony `Email`) statt Header;
  `CodeMailFailureSubscriber` auf `FailedMessageEvent` mit Priorität 100 (Core 0).
- **Transport:** `mailer.transports` wird lazy (Service-Closure) geholt, damit eine kaputte Mail-Konfiguration nur den
  Versand scheitern lässt, nicht den Login. Kein Absender konfiguriert → gescheitert (`email_code_failed`, Grund
  `no_sender`); `core.staging` → kein Versand in 6.6 und 6.7 (R9).
- **Code-Laufzeit:** Die Mail nennt `ceil(effektive Laufzeit / 60)` Minuten; bei Login-Challenges also höchstens 5 (R10).
- **Auto-Versand:** wenn E-Mail der einzige *nutzbare* Methodentyp ist (eine TOTP-Methode mit nicht mehr
  entschlüsselbarem Secret zählt trotzdem als nutzbar; eine E-Mail-Methode mit geänderter Adresse nicht).
  `email_hint` steht immer im 401-Payload (`null`, wenn E-Mail nicht angeboten wird).
- **Versandgrenzen (R3/R7):** Ein gescheiterter Versand wird exakt zurückgerollt (Challenge-Zähler und letzter
  Versand, Stundenzähler des Users), die 60-s-Sperre bleibt.
- **Adresswechsel-Meldung (R22):** nur, wenn eine E-Mail-Methode mit der *alten* Adresse nutzbar war und sich die
  normalisierte Adresse wirklich ändert; keine Meldung bei schon unbrauchbarer Methode oder beim Zurückändern.
- **Pending-Zeilen:** höchstens eine unbestätigte Methode pro Setup-Challenge (Wechsel TOTP↔E-Mail löscht die ersetzte,
  abgelehnte Aufrufe legen nichts an) und höchstens eine unbestätigte E-Mail-Methode aus dem Profil. Pro User höchstens
  eine E-Mail-Methode, geprüft beim Start und beim Bestätigen (nicht atomar).
- **`APP_SECRET`-Wechsel bei E-Mail-Methoden (R26):** Eine E-Mail-Methode, deren Adressbindung nicht mehr
  entschlüsselbar ist, zählt als *eingerichtet* (`UsableMethods::configured()`: nutzbare Methoden plus nicht
  entschlüsselbare E-Mail-Methoden) – für `RequirementEvaluator` (Challenge, nie `setup_required` ihretwegen),
  `configured` in `/me` und `users/status`, das Löschen der letzten Methode und das Neuerzeugen der
  Wiederherstellungscodes. Sie ist aber *nicht nutzbar*: kein Auto-Versand, nicht in `methods`, `/challenge/email`
  lehnt ab, `FactorVerifier` prüft `email` nicht. Ein Nur-E-Mail-User kommt wie bei TOTP mit nicht entschlüsselbarem
  Secret nur per Wiederherstellungscode oder Reset hinein (401 mit `methods: []`; der Login-Schritt öffnet dann direkt
  die Eingabe des Wiederherstellungscodes). Eine E-Mail-Methode mit geänderter Adresse bleibt wie bisher unbrauchbar
  und zählt nicht. `users/status.types` bleibt bei nutzbaren Typen.
- **Ersetzte E-Mail-Methoden (M3):** Nach dem Bestätigen einer neuen E-Mail-Methode (Zwangseinrichtung über den
  Grant und Profil) werden die übrigen unbrauchbaren E-Mail-Methoden des Users gelöscht (Adresse geändert und nicht
  entschlüsselbar; Audit `method_removed`), damit höchstens eine E-Mail-Methode bleibt.
- **`/challenge/totp`** prüft wie `/challenge/email` `SetupMethodOffer`: bietet die Zwangseinrichtung kein TOTP an
  (z. B. `enabledMethods` `["email"]` mit `allowEmailOnly`), antwortet die Route `400 MUCKI_ADMIN_2FA__INVALID_INPUT`.
- **Code-Vergleich in SQL:** Auf dem DB-Pfad wird der Code-HMAC per SQL-`=` in einem bedingten UPDATE verglichen
  (verbraucht den Code atomar), nicht mit `hash_equals`. Das ist vertretbar: Verglichen wird ein HMAC-SHA256 eines
  zufälligen, an die Challenge gebundenen Codes mit geheimem Schlüssel; ein Timing-Unterschied verrät höchstens
  Präfixe eines HMAC, den der Angreifer ohne Schlüssel keinem Code zuordnen kann, und jeder Versuch kostet einen der
  5 Versuche der Challenge.
