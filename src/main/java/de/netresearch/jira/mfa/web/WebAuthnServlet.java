package de.netresearch.jira.mfa.web;

import com.atlassian.jira.user.ApplicationUser;
import com.yubico.webauthn.exception.RegistrationFailedException;
import de.netresearch.jira.mfa.core.AttemptLimiter;
import de.netresearch.jira.mfa.core.LogText;
import de.netresearch.jira.mfa.core.EnforcementPolicy.Requirement;
import de.netresearch.jira.mfa.core.RelyingParties;
import de.netresearch.jira.mfa.core.RequestClassifier;
import de.netresearch.jira.mfa.service.MfaService;
import de.netresearch.jira.mfa.service.PasskeyService;
import de.netresearch.jira.mfa.service.PendingRequests;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.inject.Inject;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;
import java.io.IOException;
import java.io.Reader;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * JSON endpoints for the WebAuthn ceremonies, all POST with the X-MFA-Token header:
 * /plugins/servlet/mfa/webauthn/{register|authenticate}/{options|finish}
 */
public class WebAuthnServlet extends MfaServletSupport {
    private static final Logger LOG = LoggerFactory.getLogger(WebAuthnServlet.class);
    private static final int MAX_BODY = 64 * 1024;
    static final String S_FIRST_FACTOR_CODES = "de.netresearch.jira.mfa.firstFactorCodes";

    @Inject
    public WebAuthnServlet(MfaService mfa) {
        super(mfa);
    }

    @Override
    protected void post(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        ApplicationUser u = user();
        if (u == null) {
            json(resp, 401, "{\"error\":\"not logged in\"}");
            return;
        }
        if (!MfaService.csrfValid(req)) {
            json(resp, 403, "{\"error\":\"invalid token\"}");
            return;
        }
        // Plugin servlets are dispatched under /plugins/servlet, so the path info
        // still carries the module's own prefix (/mfa/webauthn/...).
        String path = RequestClassifier.dispatchPath(req.getServletPath(), req.getPathInfo());
        int at = path.indexOf("/webauthn/");
        path = at < 0 ? "" : path.substring(at);
        HttpSession session = req.getSession(true);
        Requirement r = mfa.requirement(u);
        PasskeyService pk = mfa.passkeys();
        try {
            if (("/webauthn/register/options".equals(path) || "/webauthn/register/finish".equals(path)
                    || "/webauthn/authenticate/options".equals(path) || "/webauthn/authenticate/finish".equals(path))
                    && !mfa.allowRequest(req.getRemoteAddr())) {
                json(resp, 429, "{\"error\":\"locked\"}");
                return;
            }
            switch (path) {
                case "/webauthn/register/options":
                    if (r == Requirement.VERIFY && !mfa.isVerified(session, u)) {
                        json(resp, 403, "{\"error\":\"verify first\"}");
                        return;
                    }
                    String regRequest = pk.startRegistration(u.getKey(), u.getUsername(), u.getDisplayName());
                    MfaService.putForUser(session, MfaService.S_REG_REQUEST, u.getKey(), regRequest);
                    json(resp, 200, PasskeyService.creationJson(regRequest));
                    return;
                case "/webauthn/register/finish": {
                    if (r == Requirement.VERIFY && !mfa.isVerified(session, u)) {
                        json(resp, 403, "{\"error\":\"verify first\"}");
                        return;
                    }
                    String stored = MfaService.takeForUser(session, MfaService.S_REG_REQUEST, u.getKey());
                    if (stored == null) {
                        json(resp, 400, "{\"error\":\"no registration in progress\"}");
                        return;
                    }
                    boolean hadFactor = mfa.hasFactor(u.getKey());
                    String label = label(req);
                    pk.finishRegistration(u.getKey(), stored, body(req), label);
                    mfa.passkeyRegistered(u, label);
                    if (!hadFactor) {
                        mfa.firstFactorAdded(u);
                        mfa.markVerified(req, u);
                    }
                    if (mfa.remainingRecoveryCodes(u.getKey()) == 0) {
                        List<String> codes = mfa.regenerateRecoveryCodes(u);
                        MfaService.putForUser(req.getSession(true), S_FIRST_FACTOR_CODES, u.getKey(), String.join("\n", codes));
                    }
                    json(resp, 200, "{\"ok\":true}");
                    return;
                }
                case "/webauthn/authenticate/options":
                    if (r != Requirement.VERIFY) {
                        json(resp, 400, "{\"error\":\"no passkey verification needed\"}");
                        return;
                    }
                    if (mfa.lockedUntil(u) != null) {
                        json(resp, 429, "{\"error\":\"locked\"}");
                        return;
                    }
                    String authRequest = pk.startAssertion(u.getKey(), RelyingParties.originHost(req.getHeader("Origin")));
                    // one request per open verify page: a second page must not replace the first one's
                    MfaService.putForUser(session, MfaService.S_AUTH_REQUEST, u.getKey(), PendingRequests.add(
                            MfaService.getForUser(session, MfaService.S_AUTH_REQUEST, u.getKey()), authRequest));
                    json(resp, 200, PasskeyService.requestJson(authRequest));
                    return;
                case "/webauthn/authenticate/finish": {
                    String assertion = body(req);
                    String challenge = PasskeyService.responseChallenge(assertion);
                    String[] taken = PendingRequests.take(
                            MfaService.getForUser(session, MfaService.S_AUTH_REQUEST, u.getKey()),
                            request -> challenge != null && challenge.equals(requestChallengeOrNull(request)));
                    if (taken[1] == null) {
                        session.removeAttribute(MfaService.S_AUTH_REQUEST);
                    } else {
                        MfaService.putForUser(session, MfaService.S_AUTH_REQUEST, u.getKey(), taken[1]);
                    }
                    String stored = taken[0];
                    if (stored == null || r != Requirement.VERIFY) {
                        json(resp, 400, "{\"error\":\"no verification in progress\"}");
                        return;
                    }
                    AttemptLimiter.Admission admission = mfa.beginAttempt(u);
                    if (admission == AttemptLimiter.Admission.REFUSED) {
                        json(resp, 429, "{\"error\":\"locked\"}");
                        return;
                    }
                    boolean ok;
                    try {
                        ok = pk.finishAssertion(u.getKey(), stored, assertion);
                    } catch (IOException | IllegalArgumentException e) {
                        // unreadable or malformed assertion: a failed attempt
                        LOG.info("passkey assertion rejected for {}: {}", u.getUsername(), e.toString());
                        ok = false;
                    } catch (RuntimeException e) {
                        // A server fault (database, stored data). The attempt beginAttempt counted
                        // stays counted, so it is audited like a failure; the user gets a 500.
                        LOG.error("passkey verification of {} failed on the server", u.getUsername(), e);
                        mfa.attemptFailed(u, admission, "passkey (server error)", req.getRemoteAddr());
                        json(resp, 500, "{\"error\":\"internal error, try again\"}");
                        return;
                    }
                    if (!ok) {
                        MfaService.VerifyOutcome o = mfa.attemptFailed(u, admission, "passkey", req.getRemoteAddr());
                        json(resp, o == MfaService.VerifyOutcome.LOCKED ? 429 : 401, "{\"error\":\"passkey not accepted\"}");
                        return;
                    }
                    String target = takeReturnUrl(req);
                    mfa.recordPasskeySuccess(u, req.getRemoteAddr());
                    mfa.markVerified(req, u);
                    String olderRpId = olderRpIdForNotice(pk, stored);
                    if (olderRpId != null) {
                        // the notice page shows where the passkey belongs and then leads on to the target
                        MfaService.putForUser(req.getSession(true), NoticeServlet.S_NOTICE, u.getKey(), olderRpId + "\n" + target);
                        target = req.getContextPath() + SERVLET + "/notice";
                    }
                    json(resp, 200, "{\"ok\":true,\"redirect\":" + jsonString(target) + "}");
                    return;
                }
                default:
                    if (LOG.isInfoEnabled()) {
                        LOG.info("unknown WebAuthn endpoint: servletPath={} pathInfo={}",
                                LogText.clean(req.getServletPath()), LogText.clean(req.getPathInfo()));
                    }
                    json(resp, 404, "{\"error\":\"unknown endpoint\"}");
            }
        } catch (RegistrationFailedException e) {
            LOG.info("passkey registration rejected for {}: {}", u.getUsername(), e.getMessage());
            errorJson(resp, 400, "{\"error\":\"registration rejected\"}");
        } catch (IOException e) {
            // unreadable request (malformed JSON, oversized body); mfa.js reads every answer as JSON
            LOG.info("WebAuthn request of {} not readable: {}", u.getUsername(), e.toString());
            if (!resp.isCommitted()) {
                errorJson(resp, 400, "{\"error\":\"request not accepted\"}");
            }
        } catch (RuntimeException e) {
            // A server-side failure. No reset(): it would also drop the Set-Cookie of a session ID
            // that markVerified has just rotated, logging the user out.
            LOG.error("WebAuthn request of {} failed", u.getUsername(), e);
            if (!resp.isCommitted()) {
                errorJson(resp, 500, "{\"error\":\"internal error, try again\"}");
            }
        }
    }

    /**
     * Writes an error answer from an exception handler. If even that fails, the
     * client is gone; there is nobody left to answer, so it is only logged.
     */
    private static void errorJson(HttpServletResponse resp, int status, String body) {
        try {
            json(resp, status, body);
        } catch (IOException e) {
            LOG.debug("could not send the WebAuthn error answer: {}", e.toString());
        }
    }

    /**
     * The older relying party ID of the passkey just used, if the notice is configured;
     * otherwise null. The notice is optional: a failure here must not fail the sign-in.
     */
    private String olderRpIdForNotice(PasskeyService pk, String storedRequest) {
        if (mfa.settings().noticeDeadline.isEmpty()) {
            return null;
        }
        try {
            return pk.olderRpId(storedRequest);
        } catch (IOException | RuntimeException e) {
            LOG.warn("cannot tell the relying party ID of a passkey sign-in; no notice shown: {}", e.toString());
            return null;
        }
    }

    private static String requestChallengeOrNull(String storedRequest) {
        try {
            return PasskeyService.requestChallenge(storedRequest);
        } catch (IOException | RuntimeException e) {
            return null;
        }
    }

    private static String label(HttpServletRequest req) {
        String raw = req.getHeader("X-MFA-Label");
        String label;
        try {
            label = raw == null ? "" : URLDecoder.decode(raw, StandardCharsets.UTF_8).trim();
        } catch (IllegalArgumentException e) {
            label = "";
        }
        if (label.isEmpty()) {
            label = "Passkey";
        }
        return label.length() > 60 ? label.substring(0, 60) : label;
    }

    private static String body(HttpServletRequest req) throws IOException {
        StringBuilder b = new StringBuilder();
        char[] buf = new char[4096];
        try (Reader r = req.getReader()) {
            int n;
            while ((n = r.read(buf)) > 0) {
                b.append(buf, 0, n);
                if (b.length() > MAX_BODY) {
                    throw new IOException("request body too large");
                }
            }
        }
        return b.toString();
    }
}
