# Netresearch Jira MFA

A Jira Server / Data Center 9.12 app that makes a second factor mandatory for browser logins. After the normal password (LDAP/AD or internal directory) login, a browser session must confirm one of:

- a code from an authenticator app (TOTP, RFC 6238: SHA-1, 6 digits, 30 seconds),
- a passkey or hardware security key (WebAuthn),
- a one-time recovery code.

Until it does, Jira serves nothing but the plugin's own pages, static resources and logout. Users without a factor are sent to enrolment, during a configurable grace period (default 14 days) with a "Remind me later" option, after it without one.

Built for Jira Software 9.12.3 (compiled for Java 11) and tested against it on Java 17 and on Java 11, with a Server and with a Data Center licence.

## How it works

| Part | Implementation |
|---|---|
| Enforcement | Servlet filter module at `before-dispatch` on `/*`. At that point Seraph and the token filters have identified the user, so the plugin needs no change to Jira's `seraph-config.xml` (a custom Seraph authenticator would). |
| Session state | A verified session carries the user key and the time of verification in a session attribute; the session ID is rotated on verification. Removing a factor, creating new recovery codes or an admin reset ends every other verified session of that user (the session that made the change stays verified); enrolling the first factor ends other sessions that were let through because no factor was needed. A new session, including one created by the "remember me" cookie, must verify again (tested: a request with only the remember-me cookie is sent to the plugin's page). |
| TOTP | Codes from [java-otp](https://github.com/jchambers/java-otp); one step of clock drift either way; a code from an already used step is rejected (replay). |
| Passkeys | [Yubico java-webauthn-server](https://github.com/Yubico/java-webauthn-server) does all parsing and signature checks. Relying party ID = host of the Jira base URL (configurable), stored with each passkey; allowed origins = base URL and the configured related origins. ES256 and RS256. Non-discoverable credentials, user verification preferred. |
| Storage | Active Objects tables `AO_..._USER_STATE`, `..._PASSKEY`, `..._RECOVERY_CODE`, `..._ATTEMPT` (namespace `NRMFA`). TOTP secrets are AES-256-GCM encrypted. |
| Encryption key | `$JIRA_HOME/data/mfa/secret.key`, created on first use with mode 600. **It is part of the backup.** Without it, every stored TOTP secret is unreadable. The plugin then does not create a new key while TOTP secrets exist: TOTP codes are refused (logged as an error), recovery codes and passkeys still work, TOTP users without either must be reset, and nobody can add an authenticator app until the file is restored or every TOTP user is reset. Restoring the right file brings TOTP back without a restart (the key is read again after a failed decryption). |
| Recovery codes | 10 codes of 10 characters (50 bits each), stored as salted PBKDF2-HMAC-SHA256 hashes, deleted when used. Issued automatically with the first factor. |
| Rate limiting | 5 second-step attempts within 15 minutes that do not succeed lock the second step for 15 minutes (both configurable). An attempt is counted when it starts, so parallel requests cannot test more codes than the limit. Active Objects shares counts and lockouts across nodes and restarts. The latest account failure history remains available for 30 days or the configured window, whichever is longer, so a longer window can include prior attempts. Success or an account reset normally clears it. If cleanup fails after successful verification, Jira logs a warning and the sign-in still succeeds. A separate IP limit allows 120 requests in a rolling minute across code verification and WebAuthn options and finish (including registration), then returns HTTP 429 for one minute. Successful sign-ins and account resets leave this IP limit intact. |
| Pages and languages | The second step leads with the user's strongest factor. With a passkey, the verify page opens the browser's passkey prompt by itself (once per page load, after the page has focus); cancelling it leaves a hint and the button, and codes sit behind "Other ways to sign in". Without a passkey, the code field is the main path and the recovery code is folded away. The setup page offers the passkey first, marked as recommended, and folds the authenticator app away as the alternative (it opens by itself in a browser without WebAuthn). Page texts are English and German (`i18n/mfa.properties`, `i18n/mfa_de.properties`), in the user's Jira profile language, else Jira's default language; the browser language is not read, and the administration pages stay English. |
| Audit | Enrolment, removal, success, failure, lockout, recovery-code use, admin reset, settings change and rejected Basic authentication go to Jira's audit log (category "Multi-factor authentication", area Security) and to the logger `de.netresearch.jira.mfa.audit`. |

### Requests that are not browser sessions

- **Personal access tokens** (`Authorization: Bearer`) pass without a second step. The plugin recognises a token login by the request attribute `access.token.request`, which Jira's bundled `pats-plugin` sets only after a valid token. The header alone is not trusted: Jira serves a request that carries a valid session cookie and an invalid Bearer token as the session user, so header-based skipping would let a password-only session through.
- **HTTP Basic authentication** (username and password on REST) bypasses the second factor, so it ends when the second factor becomes binding for a user (see "Basic authentication and the grace period" below). A refused request gets `401` and a hint to use a personal access token. A Basic request counts as Basic only when Seraph accepted the header's password in that same request (request attribute `os_authstatus` = `success`; Seraph checks a Basic header on every request, also when a session cookie is sent). With a wrong password the user may still come from a session or remember-me cookie; such a request is treated as a session request.
- **Cookie sessions created through `/rest/auth/1/session`** are ordinary sessions and must verify like a browser login (API calls get `401` JSON).
- **The dashboard's login gadget** posts the password by XHR to `/rest/gadget/1.0/login`. That resource is open to an unverified session when both the container's dispatch path and the raw request path are exactly `/rest/gadget/1.0/login` (one `;` parameter on the last segment, such as `;jsessionid=…`, is accepted; any further segment after it, `..;` and encoded separators are not): Seraph has logged the user in when the request arrives, the resource answers the login outcome and a few public settings (no user data), and on success the gadget navigates to Jira's start page, where the second step is asked for. A challenge on the XHR itself would read as "username and password are incorrect" in the gadget.
- **Incoming mail handlers and other background jobs** do not pass through the servlet filter and are not affected.
- **OAuth 1.0a (application links)** passes without a second step. Clients such as a time tracker that books worklogs on behalf of a user sign each request with the link's consumer key and the access token the user granted on Jira's authorize page (`/plugins/servlet/oauth/authorize`). That page is not an open path: a user with a factor reaches it only from a verified session; during the grace period, and for users who are not enforced, it opens after the password like any other page. The plugin recognises an OAuth request by the request attribute `com.atlassian.oath.request-flag` (spelled "oath"), which Jira's bundled OAuth service provider plugin sets only after it has verified the signature and the token; the `Authorization: OAuth` header alone is not trusted. Two-legged OAuth passes as well, if an administrator enables it for a link: without impersonation the link acts as the user configured on it, with impersonation as any user it names, in both cases without a token from that user. OAuth 2.0 requests are not exempted.

### Basic authentication and the grace period

| User state | Basic authentication |
|---|---|
| Not enforced and no factor | allowed |
| Enforced, no factor, grace period running | allowed, so existing scripts keep working while people enrol |
| Enforced, no factor, grace period expired | refused |
| Has a factor (TOTP or passkey), also during the grace period | refused |
| On the Basic allow-list (service accounts), or policy set to "Allow" | allowed |

Refusing Basic as soon as a user has enrolled is deliberate: if the password alone still opened the REST API, the factor would not protect against a leaked password. An enrolled user can create a personal access token from a verified browser session (*Profile > Personal Access Tokens*).

## Build

The host needs only Docker. Maven runs in `maven:3.9.9-eclipse-temurin-11` (the Atlassian public repository is declared in `pom.xml`) and a local repository in `~/.cache/jira-mfa-m2` (override with `MAVEN_CACHE`), which the script creates:

```bash
build/mvn.sh -B package          # runs the unit tests
ls target/jira-mfa-plugin-*.jar
```

Host versions are pinned in `pom.xml` to what Jira 9.12.3 ships (Active Objects 5.0.3, SAL 5.0.3, audit API 1.15.1, Spring Scanner 3.0.3). The WebAuthn library and its Jackson, Guava and CBOR dependencies are embedded in the jar and not imported from Jira.

## Install

1. Back up the database and `$JIRA_HOME`.
2. Start Jira with the recovery account configured, so a way in exists that never needs a second factor (see "Lockout and emergencies"), or make sure you know how to set it.
3. Upload the jar in *Administration > Manage apps > Upload app*. Uploading must be enabled (`-Dupm.plugin.upload.enabled=true` on Jira 9.x). Alternatively use `read -rs JIRA_PAT && export JIRA_PAT && JIRA_BASE_URL=<base URL> it/install-plugin.sh <jar>` (UPM REST API; `read -rs` keeps the token out of the shell history) with a personal access token of an administrator: UPM issues its upload token to a token request with `os_authType=any`, not with `os_authType=basic`. Basic authentication (`JIRA_ADMIN_USER`/`JIRA_ADMIN_PASS`) works too until that administrator has enrolled or the grace period has expired; after that the plugin refuses it.
4. Open *Administration > System > Security > Two-step verification* (`/plugins/servlet/mfa/admin`) and review the settings before users log in. The plugin is **active immediately after installation** with the defaults below.

### Update

Upload the new jar over the installed version; do not disable or uninstall the app first. During an update Jira takes the running version out of service before the new version's filter is in place (0.3 to 4.5 seconds on the test instance). The outgoing version bridges that time: it answers `503` with `Retry-After` to every request whose user has not completed the second step, and a page reloads by itself. Verified sessions, personal access tokens, OAuth, Basic requests of allow-listed users, and exempt users (sessions and Basic) continue. Users outside the enforced groups who have not set up a second factor continue for at most five minutes after the app last checked that their session needs none; using the session does not extend that time. Everybody else, including users in their grace period, waits like an unverified session. A request that arrives in the milliseconds in which Jira removes a filter can get a `500` from Jira itself, with or without a verified session; repeating it works. If the outgoing version cannot read when factors were last changed or reset, and has no values from a failed update before, it writes a `WARN` line to `atlassian-jira.log` and holds all sessions of logged-in users except `recovery_admin`, also verified ones and those of exempt users.

- **The version that is being replaced has to contain this protection.** Versions up to and including 0.4.0 do not: while one of them is updated, whoever has only the password is let in for those seconds. Do that update while users cannot reach Jira, for example with the reverse proxy closed to them.
- **Disabling or uninstalling the app and enabling or installing it again is not covered.** The second factor is off for everybody until the app has started.
- **If the new version does not start, or needs longer than two minutes to start** (Jira waits up to five), the outgoing version stops answering `503` two minutes after the update began, so that Jira stays usable. From then on there is no second factor until the new version runs, as with a disabled app. The first request after the two minutes writes an `ERROR` line of `UpdateGuard` to `atlassian-jira.log`. Check that the app is enabled after each update; a working version with the same or a higher version number can be uploaded over the failed one.
- **If the outgoing version cannot set the protection up** (its settings cannot be read, or Jira refuses the filter), the update runs without it: whoever has only the password is let in until the new version runs. `atlassian-jira.log` then has the `ERROR` line "The second step is not enforced while the app is updated". Look for it after each update. Taken from this app's code, not measured.
- **Disabling or uninstalling the app after a failed update does not end the `503` answers at once.** They end two minutes after the update began, as described above. Taken from this app's code, not measured.
- **Updating another app that this app depends on is not covered either** (Active Objects, for example). Jira's plugin system then disables this app and enables it again without announcing an update of it. Taken from the plugin system's code, not measured.
- **Jira ignores an upload of a lower version than the installed one** and still reports the upload as done. Going back to an older version takes uninstalling the app first, with the second factor off until it is installed again.
- **Data Center clusters are not tested.** The protection acts on the node whose plugin system announces the update; whether every node does has not been checked.

### Settings

| Setting | Default | Notes |
|---|---|---|
| Active | on | Off = no checks at all. |
| Groups that must use a second factor | empty = all users | One group per line. Users outside these groups are not forced, but once they enrol they are always challenged. |
| Exempt groups / exempt users | empty | Never challenged, even with a factor; a password-only session can then also change the user's factors (see "Use"). Use for emergencies, not as a standing policy. |
| Grace period | 14 days | Counted from the first request at which the user is enforced and has no factor. Users who become enforced later, for example when the group list is widened, get the full period from then. A grace period that has started is not restarted by leaving and re-entering an enforced group; removing one's last factor (possible only while not enforced) or an admin reset clears it, and it starts again at the next request as an enforced user. 0 = enrol at the next login. |
| HTTP Basic authentication | Block | Block for users who have a factor or whose grace period has expired. |
| Users still allowed to use Basic | empty | Service accounts and scripts that cannot use a token yet. `*` allows everyone. |
| Passkey relying party ID | empty = base URL host | Enter a host name such as `jira.example.com` without a scheme, port or path. Jira saves it in lower case. The page shows the ID new passkeys get now. A registered passkey keeps the ID it was registered under; see "Moving Jira to a new host name" before changing this setting or the base URL. |
| Relying party ID of passkeys without a stored ID | empty = the current one | The ID of passkeys the plugin stored no ID for: those registered with version 0.2.0 or older, usually under the old host name. Not the ID for new passkeys, which is the setting above. |
| Further origins | empty | Origins besides the base URL that Jira is used from, one per line: `https://host` or `https://host:port` (`http` only for `localhost`), without path, query, user name or wildcard. An invalid entry is refused. With at least one entry, `/.well-known/webauthn` answers the list of allowed origins without a login. |
| Last day for passkeys of an older relying party ID | empty = no notice | A date (`YYYY-MM-DD`). With a date, a sign-in with a passkey of another relying party ID than the current one leads to a page that names the host the passkey belongs to and this date, and links to the setup page; *Continue to Jira* goes on to the page the sign-in was for. Shown once per sign-in, in the user's language. With a date set, the setup page also shows which host each passkey belongs to, for users who have a passkey of an older ID. The date is not enforced: such passkeys keep working after it. |
| Name shown in authenticator apps | `Jira` | Issuer in the otpauth URI. |
| Failed attempts / lockout minutes | 5 / 15 | |

## Use

- Users manage their factors at *Profile menu > Two-step verification* (`/plugins/servlet/mfa/setup`): add passkeys or security keys (offered first), add an authenticator app (QR code or manual key), remove factors (the last factor of an enforced user cannot be removed) and create new recovery codes. The passkey list shows when each key was added and last used (UTC dates), or *Never*. Choose *Rename* to change a name (1–60 characters). Jira records the change in the audit log.
- A session that has not passed the second step can open the setup page only while the user has no factor at all, or while the user needs no second step (exempt, or *Active* unchecked). Otherwise somebody holding only the password could add their own authenticator. In the second case a password-only session can manage the user's factors: if the password may be known to someone else, change it and reset the user before lifting an exemption or re-activating.
- Administrators see every user's state at *Administration > User management > Two-step verification* (`/plugins/servlet/mfa/admin/users`, system administrators, secure administrator session): must set up at the next login, grace period running (with its end), grace period not started, set up, exempt or not enforced, together with authenticator app, number of passkeys and unused recovery codes. Most urgent first; filter by state, name or email, include inactive users, download as CSV. When a user has a passkey of another relying party ID than the current one, the number per ID is shown as well; the CSV has it in the column `passkey_rp_ids`. A passkey without a stored ID counts under *Relying party ID of passkeys without a stored ID*, else under the current ID. The page starts no grace period. *Details* opens the reset page for the user.

## Moving Jira to a new host name

A passkey belongs to the relying party ID it was registered under, normally the old host name. Browsers with [related origin requests](https://www.w3.org/TR/webauthn-3/#sctn-related-origins) accept it on the new host as long as the old host lists the new origin at `/.well-known/webauthn`. The following steps use `jira.example.com` as the old and `jira.example.org` as the new host, and assume that *Passkey relying party ID* is empty, so the old ID is `jira.example.com`. If it is set (for example to `example.com`), that value is the old ID: check the list in step 1 at `https://<old ID>/.well-known/webauthn`, and enter the value in step 3.

1. Enter both origins, `https://jira.example.com` and `https://jira.example.org`, in *Further origins*. The base URL is always allowed as well, but after step 4 it is the new one, so the old one has to be listed. Check that `https://jira.example.com/.well-known/webauthn` answers `200`, `application/json` and both origins, without a login and without a redirect.
2. Serve Jira on both hosts. Keep serving the old host for the whole move: **it must keep answering `/.well-known/webauthn` itself**. A redirect of the old host to the new one must exclude this path.
3. Set *Relying party ID of passkeys without a stored ID* to the old ID (`jira.example.com`). Do this **before** step 4: passkeys without a stored ID otherwise count as passkeys of the new host and stop working. If that happened, setting the value brings them back.
4. Change the base URL to the new host, and the *Passkey relying party ID* as well if it is set: a set value wins over the base URL. New passkeys are now registered for `jira.example.org`, also from the old host (through the list on the new host).
5. Ask users to add a new passkey on the setup page. The authenticator that holds the old passkey can hold the new one too. To have the plugin ask them, set *Last day for passkeys of an older relying party ID*: from then on, every sign-in with an old passkey shows the notice described under "Settings". On the old host the old passkey is asked for as long as the user has one, so the notice keeps coming until the old passkey is deleted.
6. Retire the old host when the users have done that, and remove its entry from *Further origins*. The users overview shows who still has only old ones: after step 4 it lists the relying party IDs under the number of passkeys of every user who has one of another ID than the current one. The CSV has them for every user with a passkey, in the last column.

Authenticator apps (TOTP) and recovery codes do not depend on the host name; nobody loses them. A user whose only passkey belongs to the retired host signs in with a recovery code or another factor, or has to be reset by an administrator.

Browser support for related origin requests: Chrome and Edge 128, Safari 18, Firefox 152. Older browsers use the old passkey on the old host only, the new passkey on the new host only. An assertion carries one relying party ID: with passkeys of several IDs the plugin asks for the one that fits the host the page was opened on, otherwise for the configured one. The page does not offer the others.

Jira with a context path (`https://jira.example.com/jira`) answers at `/jira/.well-known/webauthn`. Browsers read the path at the root of the host, so the reverse proxy has to map it there, without a redirect.

## Lockout and emergencies

### A user lost their phone or key

1. If the user still has recovery codes: they enter one instead of the TOTP code and then add a new factor and create new recovery codes on the setup page.
2. Otherwise an administrator opens `/plugins/servlet/mfa/admin`, looks up the username and presses *Remove all second factors*. That deletes the user's TOTP secret, passkeys and recovery codes, clears a lockout, ends every session of the user that existed before the reset (verified or not; pages are sent to the login page, REST gets `401`) and removes the user's "remember my login" tokens, as Jira's own user administration does (if that fails, the Jira log says so; clear them there by hand). Personal access tokens are not touched: revoke the user's tokens as well, or a token created from a session verified with the lost factor keeps working. The grace period starts again at the user's next request (if the user is enforced), so the user can log in with the password and enrol again. Confirm the user's identity out of band before resetting: the reset reduces the account to its password.

### A user is locked out after failed attempts

Wait for the lockout period (default 15 minutes), or have an administrator reset the user (which also removes the factors). If the user did not make the failed attempts, someone else knows the password: change the password first, then reset. The reset ends every session of the user that existed before it, verified or not, so a session opened with the old password cannot enrol a factor afterwards.

### All administrators are locked out

Use Jira's recovery mode, which the plugin honours:

1. Stop Jira and add `-Datlassian.recovery.password=<a long random password>` to `JVM_SUPPORT_RECOMMENDED_ARGS` (`bin/setenv.sh`, or the Docker environment variable).
2. Start Jira and log in as `recovery_admin` with that password. The plugin never challenges `recovery_admin` while that system property is set.
3. Fix the situation: reset an administrator's factors on the MFA admin page, add an exempt user, uncheck *Active*, or disable the app in *Manage apps*.
4. Remove the system property and restart.

### Disable the plugin without logging in

- **Remove the jar (tested):** stop Jira, delete `$JIRA_HOME/plugins/installed-plugins/plugin_<number>_jira-mfa-plugin-<version>.jar`, start Jira. In the test the plugin was gone afterwards and password logins worked without a second step. The Active Objects tables and `$JIRA_HOME/data/mfa/secret.key` stay; reinstalling restores the previous state.
- **Recovery mode (tested):** see above; `recovery_admin` can disable the app in *Manage apps* or uncheck *Active* on the MFA admin page.
- **Safe mode** (*Manage apps > Enter safe mode*) disables every user-installed app, this one included. It needs an administrator session, so use recovery mode first if no administrator can log in. Not tested.
- **Disable at startup (Server licence only):** `-Datlassian.plugins.startup.options="--disable-addons=de.netresearch.jira.jira-mfa-plugin"` ([Atlassian: Start and stop Jira applications](https://confluence.atlassian.com/adminjiraserver0900/start-and-stop-jira-applications-1142255793.html)). Atlassian states that it "does not work for Jira Data Center applications", and on the Data-Center-licensed test instance the plugin indeed stayed enabled. Untested with a Server licence; prefer removing the jar.

Disabling the plugin removes the second factor for everybody. Basic authentication is then accepted again.

## Tests

- **Unit tests** (`build/mvn.sh -B test`): RFC 6238 test vectors, drift window and replay rejection, recovery code generation, normalisation and hashing, the attempt limiter (including parallel attempts), the enforcement policy, request classification (including Jira's `/s/` cache prefix), the verified-session mark, the passkey origin and related origins, the choice of the relying party ID, which passkeys count as older, the notice deadline and the notice texts, the relying party IDs in the users overview and its CSV, complete passkey ceremonies with a software authenticator, the well-known answer, the stand-in during an update, the stored settings and the AES-GCM key handling (including a missing key file and a leftover temporary file).
- **Integration test** (`it/`) against `atlassian/jira-software:9.12.3` in Docker, driven by headless Chromium (Playwright) and `otplib` as an independent TOTP implementation:

```bash
docker network create jira-mfa-net
docker volume create jira-mfa-home
docker run -d --name jira-mfa-jira --network jira-mfa-net -p 127.0.0.1:18080:8080 \
  -v jira-mfa-home:/var/atlassian/application-data/jira \
  -e JVM_SUPPORT_RECOMMENDED_ARGS="-Dupm.plugin.upload.enabled=true -Datlassian.recovery.password=<secret>" \
  atlassian/jira-software:9.12.3
cd it && npm ci
node setup-jira.mjs <file with a timebomb licence>   # setup wizard
./install-plugin.sh ../target/jira-mfa-plugin-*.jar
JIRA_ADMIN_PAT=<admin token> JIRA_RECOVERY_PASS=<secret> node e2e.mjs
```

`related-origins.mjs` (same environment variables; needs `openssl`) serves the instance as `https://jira.example.com` and `https://jira.example.org` through a TLS proxy and covers: the well-known document (methods, path variants, anonymous and unverified session, not served by default), an invalid origin refused on the admin page, a passkey of the old host used on the new one through Chromium's related origin request, the move including a new passkey and the choice between the two on each host, the relying party IDs in the users overview and its CSV, the notice after a sign-in with an old passkey (none without a deadline, an invalid deadline refused, English and German, gone after *Continue* for that session, none for a new passkey, the wording with a new passkey and after the deadline), and the move through *Passkey relying party ID* alone: with the base URL on the old host, a passkey added there belongs to the new ID (Chromium reads the list on the new host) and signs in on the new host. With `JIRA_UPGRADE_JAR=<jar>` the first passkey comes from the plugin version installed before.

`update-gap.mjs` measures the update on a throwaway instance: `JIRA_ADMIN_PAT=<admin token> JIRA_CONTAINER=jira-mfa-jira node update-gap.mjs <jar> <jar of a higher version>`. It restarts Jira five times and updates the app five times after each start, to the same and to the higher version, while a password-only session, new logins and Basic requests ask for content in parallel with a verified session. It fails if one of the password-only requests gets content, if the verified session is refused, if Jira did not carry out an update, or if one of the three kinds of password-only requests gets no content while the app is disabled. `JIRA_BASE_URL` must be `http://<host>[:<port>]` without a path.

Not covered by the automated tests: the last-factor rule, exempt groups and users, two-legged OAuth, Service Management and the mobile app.

Licences come from [Atlassian's timebomb licences](https://developer.atlassian.com/platform/marketplace/timebomb-licenses-for-testing-server-apps/): the "10 user Jira Software Data Center license, expires in 3 hours", or for a Server licence the "10 user starter non-eval host product license, expires in 3 hours" (Jira reports it as `dataCenter: false`, type Starter). For a Java 11 runtime use the image tag `9.12.3-jdk11`; the plain `9.12.3` tag runs Java 17. `e2e.mjs` covers: grace-period offer and postponement, TOTP enrolment with QR code and manual key, recovery codes issued, second step after the next login, wrong code, replayed code, REST blocked for an unverified session (also with a garbage Bearer header), personal access token accepted, Basic authentication allowed during the grace period and refused after enrolment, after the grace period expired (set to 0 days through the admin form) and accepted again for an allow-listed user, recovery code use and single use, lockout after five failures, admin reset behind websudo, an enrolled administrator unable to reach the MFA admin page or UPM before the second step, passkey registration and login with a Chromium virtual authenticator (CDP `WebAuthn.addVirtualAuthenticator`) where the verify page opens the passkey prompt without a click, rejection of an unknown authenticator (the automatic prompt ends with a hint and no error, the recovery code field is folded away until opened), German page texts for a user whose profile language is German, "Log out" from the verify page, `recovery_admin` reaching Jira without a second step, blocked deep links and path tricks (`/browse/…`, attachments, `%2e%2e` and `..;` traversal behind an open prefix, pages and REST behind Jira's `/s/…/_/` cache prefix), Basic with and without a session cookie (correct and wrong password, allow-listed or not), a return target with a tab character, removing a factor and creating new recovery codes ending the user's other verified sessions, an admin reset ending the user's earlier sessions (verified or not) and making a remember-me cookie useless, a not-enforced user's other session being challenged after the first factor, a lockout surviving a settings change, the grace period not started by an admin lookup, the user overview (states, filter, CSV, link in User management, refused to a verified non-administrator and to an unverified session), another user logging in over a session not seeing the previous user's pending TOTP key, OAuth 1.0a through an incoming application link (the authorize page refused to an unverified session, a token granted in a verified session accepted for REST, an unsigned OAuth header on top of an unverified session's cookie challenged by the plugin), a login through the dashboard's login gadget leading an enrolled user to the second step (REST still challenged for that session, also through raw forms such as `x/..;/login` and `login;a/../login` that the container normalises to the open path), and the audit log entries.

## Open risks for a production rollout

- **Licence type and Jira's own Basic block.** `/rest/api/2/serverInfo` reports `deploymentType: Server` with both licence types; *Versions & licenses* shows which one is installed. Jira 9.12.3 also ships a global Basic-authentication block ([Atlassian: allowlist when basic authentication is disabled](https://confluence.atlassian.com/enterprise/creating-an-allowlist-when-basic-authentication-is-disabled-1044106574.html)). Atlassian documents it for Data Center, but in the test it also worked with a Server (starter) licence: after `PUT /rest/basicauth/1.0/config` with `block-requests: true`, Basic requests got `403` and allow-listed users still passed. That switch applies to everybody at once; this plugin's rule follows each user's grace period and enrolment. If both are active, a Basic request has to pass both.
- **Basic authentication stops per user at enrolment or at the end of the grace period.** Scripts running under a personal account break when that person enrols. Every refused Basic request writes an audit event; a misconfigured script polling Jira fills the audit log (an install script polling every two seconds produced 62 events in two minutes in the test).
- **Lockout.** Every enforced user who loses the factor and the recovery codes needs an administrator. Keep at least two administrators enrolled with two factors each, and store the recovery-mode password in your secrets manager before rollout.
- **Basic authentication users.** Scripts, CI jobs and integrations that log in with a password stop working for enforced users at the latest when the grace period ends. Inventory them (Jira access log, `X-AUSERNAME` with Basic) before enabling, switch them to personal access tokens or allow-list the service accounts.
- **OAuth detection is coupled to the OAuth service provider plugin** (`com.atlassian.oath.request-flag`, verified in `atlassian-oauth-service-provider-plugin` 5.0.7 of Jira 9.12.3). If a Jira upgrade changes it, OAuth requests of users with a factor are challenged again (fail closed); re-test after upgrades.
- **Jira mobile app, Service Management portal, Confluence/Bitbucket integrations:** not tested; the test image contains neither Service Management nor linked Atlassian applications. Customer accounts of the Service Management portal are treated like all other users (the portal's own login page leads to the plugin's verify/setup page); exempt the customer group if they should not need a second factor.
- **Personal access tokens are not revoked by enrolment or reset.** A token passes without a second step. Whoever had the password while the user had no factor (grace period, or not enforced) could have created one, through the browser, or through Basic (during the grace period or while not enforced); it keeps working after the user enrols. Revoke a user's tokens after enrolment or reset when the password may have leaked.
- **OAuth access tokens are not revoked by enrolment or reset either.** A token granted while the user needed no second factor (grace period, or not enforced) keeps working after the user enrols and after an admin reset. Only the user can revoke their own tokens, under *Profile > Authorized applications* after passing the second step; Jira shows that tab to the profile's owner only. Ask for that after a reset or when the password may have leaked. An administrator can only cut off a whole application link: once its incoming consumer is removed, every request signed with its key is refused (`consumer_key_unknown`), for all users of that link.
- **PAT detection is coupled to `pats-plugin` internals** (`access.token.request`, verified in `pats-plugin` 1.4.5 of Jira 9.12.3). If a Jira upgrade changes it, token requests are challenged (fail closed) rather than let through; re-test after upgrades.
- **Data Center clusters:** keep node clocks synchronized. Behind a reverse proxy, configure Jira's servlet container to derive the client address from trusted proxies only. The limiter uses `getRemoteAddr()` and ignores forwarded headers, so otherwise all clients may share a single proxy budget. Another node notices saved settings, a removed factor or an admin reset up to 30 seconds late (sessions verified there stay valid that long). Fine for a single node.
- **Settings take effect with a delay of up to 5 minutes for running sessions of users who needed no second factor**: that result is cached in the session to avoid database reads on every request. New logins see changes immediately.
- **Concurrent use of one TOTP code:** replay protection is a read-then-write per user, so two requests with the same code in the same instant can both succeed.
