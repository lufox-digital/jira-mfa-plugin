package de.netresearch.jira.mfa.web;

import com.atlassian.jira.user.ApplicationUser;
import de.netresearch.jira.mfa.service.MfaService;

import javax.inject.Inject;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;
import java.io.IOException;
import java.time.LocalDate;
import java.time.ZoneId;
import java.time.format.DateTimeParseException;

/**
 * Shown once after a sign-in with a passkey of an older relying party ID, when
 * the administrator has set a deadline for such passkeys: where the passkey
 * belongs, until when it is meant to work, and a link to the setup page. The
 * session value is taken when the page is shown, so the notice does not come
 * back in the same session. Path: /plugins/servlet/mfa/notice
 */
public class NoticeServlet extends MfaServletSupport {
    /** The older relying party ID and the target after the notice, separated by a newline; bound to the user. */
    static final String S_NOTICE = "de.netresearch.jira.mfa.notice";

    @Inject
    public NoticeServlet(MfaService mfa) {
        super(mfa);
    }

    @Override
    protected void get(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        ApplicationUser u = requireUser(req, resp);
        if (u == null) {
            return;
        }
        HttpSession session = req.getSession(false);
        String value = session == null ? null : MfaService.takeForUser(session, S_NOTICE, u.getKey());
        LocalDate deadline = deadline(mfa.settings().noticeDeadline);
        int nl = value == null ? -1 : value.indexOf('\n');
        if (nl < 0) {
            resp.sendRedirect(req.getContextPath() + "/secure/Dashboard.jspa");
            return;
        }
        String rpId = value.substring(0, nl);
        // stored by WebAuthnServlet from takeReturnUrl: the context path and a safe local path
        String target = value.substring(nl + 1);
        if (deadline == null) {
            // the setting was cleared since the sign-in: go on as if there had been no notice
            resp.sendRedirect(target);
            return;
        }
        Messages m = Messages.forCurrentUser();
        String setupLink = "<a id=\"notice-setup\" href=\"" + Html.esc(req.getContextPath() + SERVLET + "/setup") + "\">"
                + m.html("title") + "</a>";
        String[] keys = sentenceKeys(deadline, LocalDate.now(ZoneId.systemDefault()), mfa.passkeys().hasCurrentPasskey(u.getKey()));
        String body = "<div class=\"card\" id=\"passkey-notice\"><h1>" + m.html("notice.heading") + "</h1>"
                + "<p class=\"notice\">" + m.html(keys[0], rpId, m.date(deadline)) + " " + m.htmlWith(keys[1], setupLink) + "</p>"
                + "<p><a class=\"button\" id=\"notice-continue\" href=\"" + Html.esc(target) + "\">" + m.html("notice.continue") + "</a></p></div>";
        Html.page(resp, m.lang(), m.text("notice.heading"), header(req, u, true, m), body, null);
    }

    /** The configured deadline, or null if none is set or it does not parse. */
    static LocalDate deadline(String setting) {
        if (setting == null || setting.isEmpty()) {
            return null;
        }
        try {
            return LocalDate.parse(setting);
        } catch (DateTimeParseException e) {
            return null;
        }
    }

    /**
     * The two sentences of the notice: until when the passkey is meant to work
     * (the deadline day included), and what to do, which depends on whether the
     * user already has a passkey of the current relying party ID.
     */
    static String[] sentenceKeys(LocalDate deadline, LocalDate today, boolean hasCurrentPasskey) {
        return new String[]{
                today.isAfter(deadline) ? "notice.ended" : "notice.until",
                hasCurrentPasskey ? "notice.deleteOld" : "notice.createNew"};
    }
}
