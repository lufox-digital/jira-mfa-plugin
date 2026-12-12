package de.netresearch.jira.mfa.web;

import com.atlassian.activeobjects.external.ActiveObjects;
import com.atlassian.jira.user.ApplicationUser;
import com.atlassian.sal.api.transaction.TransactionCallback;
import de.netresearch.jira.mfa.ao.MfaPasskey;
import de.netresearch.jira.mfa.service.AuditLogger;
import de.netresearch.jira.mfa.service.MfaService;
import de.netresearch.jira.mfa.service.MfaStore;
import org.junit.jupiter.api.Test;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpSession;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SetupServletTest {
    private String label = "Phone";
    private long lastUsed;
    private final List<String> events = new ArrayList<>();

    private static <T> T proxy(Class<T> type, InvocationHandler handler) {
        return type.cast(Proxy.newProxyInstance(SetupServletTest.class.getClassLoader(), new Class<?>[]{type}, handler));
    }

    private final MfaPasskey key = proxy(MfaPasskey.class, (p, method, args) -> {
        switch (method.getName()) {
            case "getID": return 7;
            case "getUserKey": return "alice";
            case "getCreated": return Instant.parse("2025-01-01T00:00:00Z").toEpochMilli();
            case "getLastUsed": return lastUsed;
            case "getLabel": return label;
            case "setLabel": label = (String) args[0]; return null;
            case "save": events.add("saved"); return null;
            default: throw new AssertionError(method);
        }
    });

    private final ActiveObjects ao = proxy(ActiveObjects.class, (p, method, args) -> {
        switch (method.getName()) {
            case "executeInTransaction": return ((TransactionCallback<?>) args[0]).doInTransaction();
            case "get": return Integer.valueOf(7).equals(args[1]) ? key : null;
            default: throw new AssertionError(method);
        }
    });

    private final MfaService mfa = new MfaService(new MfaStore(ao), null, null, new AuditLogger(null) {
        @Override
        public void log(Action action, ApplicationUser subject, Map<String, String> details) {
            assertEquals(Map.of("id", "7"), details);
            events.add(action.name() + " " + subject.getKey());
        }
    }, null);

    private static ApplicationUser user(String name) {
        return proxy(ApplicationUser.class, (p, method, args) -> name);
    }

    @Test
    void onlyTheOwnerCanRenameAnExistingPasskey() {
        assertFalse(mfa.renamePasskey(user("bob"), 7, "Other"));
        assertFalse(mfa.renamePasskey(user("alice"), 8, "Missing"));
        assertEquals("Phone", label);
        assertTrue(events.isEmpty());

        assertTrue(mfa.renamePasskey(user("alice"), 7, " Work phone "));
        assertEquals("Work phone", label);
        assertEquals(List.of("saved", "PASSKEY_RENAMED alice"), events);
    }

    @Test
    void rejectsInvalidNamesBeforeSavingOrAuditing() {
        for (String invalid : new String[]{null, "", "   ", "a\nb", "x".repeat(61)}) {
            assertFalse(mfa.renamePasskey(user("alice"), 7, invalid));
        }
        assertTrue(events.isEmpty());
        assertTrue(mfa.renamePasskey(user("alice"), 7, "x".repeat(60)));
    }

    private String row(Locale locale) {
        HttpSession session = proxy(HttpSession.class, (p, method, args) -> "token");
        HttpServletRequest req = proxy(HttpServletRequest.class, (p, method, args) -> session);
        Messages m = new Messages(Map.of(Messages.PREFIX + "setup.passkey.never", "Never")::get, locale);
        return new SetupServlet(mfa).passkeyRow(req, m, key, false);
    }

    @Test
    void theRowEscapesNamesAndShowsNeverOrTheLocalizedUtcDate() {
        label = "Key\"><b>";
        String html = row(Locale.US);
        assertTrue(html.contains("<td>Never</td>"));
        assertTrue(html.contains("value=\"Key&quot;&gt;&lt;b&gt;\""));
        assertTrue(html.contains("name=\"csrf\" value=\"token\""));
        assertTrue(html.contains("value=\"passkey-rename\""));
        assertTrue(html.contains("name=\"id\" value=\"7\""));

        lastUsed = Instant.parse("2026-12-31T23:59:59Z").toEpochMilli();
        assertTrue(row(Locale.GERMANY).contains("<td>31.12.2026</td>"));
        assertTrue(row(Locale.US).contains("<td>Dec 31, 2026</td>"));
    }
}
