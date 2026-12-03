package de.netresearch.jira.mfa.web;

import com.atlassian.activeobjects.external.ActiveObjects;
import com.atlassian.jira.component.ComponentAccessor;
import com.atlassian.jira.user.ApplicationUser;
import com.atlassian.sal.api.websudo.WebSudoManager;
import de.netresearch.jira.mfa.core.MfaSettings;
import de.netresearch.jira.mfa.service.JiraEnvironment;
import de.netresearch.jira.mfa.service.MfaService;
import de.netresearch.jira.mfa.service.MfaStore;
import de.netresearch.jira.mfa.service.PasskeyService;
import de.netresearch.jira.mfa.service.SettingsStore;
import org.junit.jupiter.api.Test;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The passkey settings on the administration page: one group, the ID of new passkeys first. */
class AdminServletTest {
    private String rpId = "";
    private String baseUrl = "https://jira.example.com";

    private static <T> T proxy(Class<T> type, InvocationHandler h) {
        return type.cast(Proxy.newProxyInstance(AdminServletTest.class.getClassLoader(), new Class<?>[]{type}, h));
    }

    /** A Jira component that answers every question with a text, "no" or another such component. */
    private static Object texts(Class<?> type) {
        if (type == boolean.class) {
            return false;
        }
        return type == String.class ? "text" : proxy(type, (p, m, a) -> texts(m.getReturnType()));
    }

    private String page() {
        // switched off, so the administrator needs no second step here
        MfaSettings s = new MfaSettings(false, Set.of(), Set.of(), Set.of(), 14, MfaSettings.BasicAuthPolicy.BLOCK, Set.of(), rpId,
                Set.of("https://jira.example.org"), "jira.example.com", "2026-12-31", "Jira", 5, 15);
        SettingsStore settings = new SettingsStore(null) {
            @Override
            public MfaSettings get() {
                return s;
            }
        };
        ApplicationUser admin = proxy(ApplicationUser.class, (p, m, a) -> "isActive".equals(m.getName()) ? (Object) true : "admin");
        JiraEnvironment env = new JiraEnvironment() {
            @Override
            public ApplicationUser currentUser() {
                return admin;
            }

            @Override
            public boolean isSysAdmin(ApplicationUser u) {
                return true;
            }

            @Override
            public String baseUrl() {
                return baseUrl;
            }
        };
        ComponentAccessor.initialiseWorker(proxy(ComponentAccessor.Worker.class, (p, m, a) -> texts((Class<?>) a[0])));
        MfaStore store = new MfaStore(proxy(ActiveObjects.class, (p, m, a) -> {
            throw new AssertionError("no query expected: " + m.getName());
        }));
        MfaService mfa = new MfaService(store, settings, env, null, new PasskeyService(store, settings, env));
        WebSudoManager webSudo = proxy(WebSudoManager.class, (p, m, a) -> m.getReturnType() == boolean.class ? (Object) true : null);
        Map<String, Object> attributes = new HashMap<>();
        HttpSession session = proxy(HttpSession.class, (p, m, a) -> {
            switch (m.getName()) {
                case "getAttribute": return attributes.get(a[0]);
                case "setAttribute": attributes.put((String) a[0], a[1]); return null;
                default: return null;
            }
        });
        HttpServletRequest req = proxy(HttpServletRequest.class, (p, m, a) -> "getContextPath".equals(m.getName()) ? ""
                : "getSession".equals(m.getName()) ? session : null);
        StringWriter out = new StringWriter();
        PrintWriter writer = new PrintWriter(out);
        HttpServletResponse resp = proxy(HttpServletResponse.class, (p, m, a) -> "getWriter".equals(m.getName()) ? writer : null);
        new AdminServlet(mfa, webSudo).doGet(req, resp);
        writer.flush();
        return out.toString();
    }

    private static String group(String page) {
        int start = page.indexOf("<fieldset id=\"passkey-settings\">");
        assertTrue(start >= 0, "the passkey settings are one group");
        return page.substring(start, page.indexOf("</fieldset>", start));
    }

    /** The labelled fields of the group in page order, as "id: label". */
    private static List<String> fields(String group) {
        List<String> out = new ArrayList<>();
        Matcher m = Pattern.compile("<label for=\"([^\"]+)\">([^<]*)</label>").matcher(group);
        while (m.find()) {
            out.add(m.group(1) + ": " + m.group(2));
        }
        return out;
    }

    @Test
    void theIdOfNewPasskeysComesFirstAndTheOtherIdSaysWhichPasskeysItIsFor() {
        assertEquals(List.of(
                "rpId: " + Html.esc(AdminServlet.LABEL_RP_ID),
                "legacyRpId: Relying party ID of passkeys without a stored ID (registered with version 0.2.0 or older; usually the old host;"
                        + " empty = the current one)",
                "relatedOrigins: Further origins Jira is used from (one per line, such as https://jira.example.org)",
                "noticeDeadline: Last day for passkeys of an older relying party ID (YYYY-MM-DD; empty = no notice). After a sign-in with such a"
                        + " passkey, the user is asked to create a new one and is told this date"), fields(group(page())));
        assertTrue(AdminServlet.LABEL_RP_ID.startsWith("Passkey relying party ID, for new passkeys"), AdminServlet.LABEL_RP_ID);
    }

    @Test
    void everyPasskeySettingIsInTheGroupOnce() {
        String page = page();
        for (String id : new String[]{"rpId", "legacyRpId", "relatedOrigins", "noticeDeadline"}) {
            assertEquals(1, page.split("id=\"" + id + "\"", -1).length - 1, id);
            assertTrue(group(page).contains("name=\"" + id + "\""), id + " is in the group");
        }
    }

    @Test
    void theIdOfNewPasskeysInEffectIsShownNextToTheField() {
        assertTrue(group(page()).contains("id=\"rpId\" name=\"rpId\" value=\"\" aria-describedby=\"rpId-current\">"
                + "<p class=\"muted\" id=\"rpId-current\">Relying party ID of new passkeys now: "
                + "<code id=\"rpId-current-value\">jira.example.com</code></p>"), "empty: the base URL host");
        rpId = "jira.example.org";
        assertTrue(group(page()).contains("<code id=\"rpId-current-value\">jira.example.org</code>"), "a set value wins over the base URL");
    }

    @Test
    void aBaseUrlWithoutUsableHostIsNamedInsteadOfFailing() {
        baseUrl = "http://jira_test:8080";
        assertTrue(group(page()).contains("now: none: the host of the base URL is not a valid host name"), "no host");
        baseUrl = "http://jira test";
        assertTrue(group(page()).contains("now: none: the host of the base URL is not a valid host name"), "not a URL at all");
    }
}
