package de.netresearch.jira.mfa.web;

import com.atlassian.jira.user.ApplicationUser;
import de.netresearch.jira.mfa.core.EnforcementPolicy;
import de.netresearch.jira.mfa.core.MfaSettings;
import de.netresearch.jira.mfa.core.RequestClassifier;
import de.netresearch.jira.mfa.core.RequestClassifier.AuthScheme;
import de.netresearch.jira.mfa.core.VerifiedMark;
import de.netresearch.jira.mfa.service.JiraEnvironment;
import de.netresearch.jira.mfa.service.MfaService;
import org.slf4j.Logger;

import javax.servlet.Filter;
import javax.servlet.FilterChain;
import javax.servlet.FilterConfig;
import javax.servlet.ServletException;
import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.LongSupplier;

/**
 * Stands in for {@link MfaFilter} while the app is updated, see
 * {@link UpdateGuard}. It belongs to the outgoing version, whose services are
 * gone by then, so it decides on the request, the session and what was known
 * when the update began. What it cannot decide it answers with 503 instead of
 * a challenge, because the pages of the second step are missing as well.
 */
class HoldingFilter implements Filter {
    static final String RETRY_SECONDS = "5";
    private static final String MESSAGE = "The two-step verification app is being updated. Try again in a few seconds.";

    private final JiraEnvironment env;
    private final MfaSettings settings;
    /** Per user key {factors changed, reset at}; null when unknown, then no session counts as verified. */
    final Map<String, long[]> cutoffs;
    private final long holdNanos;
    private final LongSupplier nanoClock;
    private final long begin;
    private final Logger log;
    private final AtomicBoolean ended = new AtomicBoolean();

    HoldingFilter(JiraEnvironment env, MfaSettings settings, Map<String, long[]> cutoffs, long holdNanos, LongSupplier nanoClock, Logger log) {
        this.env = env;
        this.settings = settings;
        this.cutoffs = cutoffs;
        this.holdNanos = holdNanos;
        this.nanoClock = nanoClock;
        this.begin = nanoClock.getAsLong();
        this.log = log;
    }

    @Override
    public void init(FilterConfig filterConfig) {
        // everything comes with the constructor
    }

    @Override
    public void destroy() {
        // nothing to release
    }

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain) throws IOException, ServletException {
        HttpServletRequest req = (HttpServletRequest) request;
        if (hasEnded() || mayPass(req, env.currentUser())) {
            chain.doFilter(request, response);
            return;
        }
        HttpServletResponse resp = (HttpServletResponse) response;
        resp.setHeader("Retry-After", RETRY_SECONDS);
        String path = RequestClassifier.dispatchPath(req.getServletPath(), req.getPathInfo());
        if (MfaFilter.isApi(req, path) || !"GET".equalsIgnoreCase(req.getMethod())) {
            MfaServletSupport.json(resp, 503, "{\"errorMessages\":[\"" + MESSAGE + "\"]}");
            return;
        }
        resp.setStatus(503);
        resp.setContentType("text/html;charset=UTF-8");
        resp.setHeader("Cache-Control", "no-store");
        resp.getOutputStream().write(("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta http-equiv=\"refresh\" content=\""
                + RETRY_SECONDS + "\"><title>Jira</title></head><body><p>" + MESSAGE + "</p></body></html>").getBytes(StandardCharsets.UTF_8));
    }

    /** A version that does not start must not lock everybody out for good. Once over, the hold does not come back. */
    private boolean hasEnded() {
        if (!ended.get() && nanoClock.getAsLong() - begin >= holdNanos && ended.compareAndSet(false, true)) {
            log.error("The new version of the two-step verification app has not started in time. From now on NO second step "
                    + "is enforced until it runs. Check the app under Manage apps.");
        }
        return ended.get();
    }

    /** The cases {@link MfaFilter#decide} passes that can be told without the app's services. */
    boolean mayPass(HttpServletRequest req, ApplicationUser user) {
        if (user == null || req.getAttribute(MfaFilter.PAT_ATTRIBUTE) != null || req.getAttribute(MfaFilter.OAUTH_ATTRIBUTE) != null
                || env.isRecoveryAdmin(user)) {
            return true;
        }
        if (isBasicLogin(req, user)) {
            return settings.isBasicAuthAllowedFor(user.getUsername()) || isExempt(user);
        }
        HttpSession session = req.getSession(false);
        long[] cutoff = cutoffs == null ? null : cutoffs.getOrDefault(user.getKey(), new long[]{0L, 0L});
        if (session != null && cutoff != null) {
            if (session.getCreationTime() < cutoff[1]) {
                return false;
            }
            if (hasValidMark(session, user, cutoff[0])) {
                return true;
            }
        }
        String path = RequestClassifier.dispatchPath(req.getServletPath(), req.getPathInfo());
        if (!path.startsWith(RequestClassifier.MFA_PREFIX) && MfaFilter.isOpen(req, path)) {
            return true;
        }
        // Without the last reset a session that must end cannot be told from one that may go on.
        return (session == null || cutoff != null) && isExempt(user);
    }

    private static boolean isBasicLogin(HttpServletRequest req, ApplicationUser user) {
        String authorization = req.getHeader("Authorization");
        return RequestClassifier.scheme(authorization) == AuthScheme.BASIC && MfaFilter.basicPasswordChecked(req)
                && user.getUsername().equalsIgnoreCase(MfaFilter.basicUser(authorization));
    }

    private static boolean hasValidMark(HttpSession session, ApplicationUser user, long factorsChanged) {
        return VerifiedMark.isValid(session.getAttribute(MfaService.S_VERIFIED), user.getKey(), factorsChanged)
                || MfaFilter.noneCached(session, user, factorsChanged);
    }

    private boolean isExempt(ApplicationUser user) {
        return EnforcementPolicy.isExempt(settings, user.getUsername(), env.groups(user));
    }
}
