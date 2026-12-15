package de.netresearch.jira.mfa.web;

import com.atlassian.jira.user.ApplicationUser;
import de.netresearch.jira.mfa.core.MfaSettings;
import de.netresearch.jira.mfa.core.VerifiedMark;
import de.netresearch.jira.mfa.service.JiraEnvironment;
import de.netresearch.jira.mfa.service.MfaService;
import org.junit.jupiter.api.Test;
import org.slf4j.Logger;

import javax.servlet.ServletOutputStream;
import javax.servlet.WriteListener;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;
import java.io.ByteArrayOutputStream;
import java.io.PrintWriter;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class HoldingFilterTest {
    private static final String PAGE = "/secure/Dashboard.jspa";
    private static final long CHANGED = 5_000L;
    private static final long RESET = 2_000L;

    private final Map<String, Object> session = new HashMap<>();
    private final Map<String, Object> attributes = new HashMap<>();
    private final Map<String, String> headers = new HashMap<>();
    private final Map<String, Object> answer = new HashMap<>();
    private final ByteArrayOutputStream body = new ByteArrayOutputStream();
    private Map<String, long[]> cutoffs = Map.of("anna", new long[]{CHANGED, RESET});
    private long sessionCreated = RESET;
    private String user = "anna";
    private String method = "GET";
    private boolean recoveryAdmin;
    private List<String> groups = List.of();
    private final List<String> logged = new ArrayList<>();
    private static final long HOLD = 100L;
    private long clock = Long.MAX_VALUE - 10L; // System.nanoTime() may overflow
    private HoldingFilter filter;

    private <T> T proxy(Class<T> type, java.lang.reflect.InvocationHandler h) {
        return type.cast(Proxy.newProxyInstance(HoldingFilterTest.class.getClassLoader(), new Class<?>[]{type}, h));
    }

    private boolean passes(String path) throws Exception {
        answer.clear();
        body.reset();
        HttpSession s = proxy(HttpSession.class, (p, m, a) ->
                "getCreationTime".equals(m.getName()) ? (Object) sessionCreated : session.get((String) a[0]));
        HttpServletRequest req = proxy(HttpServletRequest.class, (p, m, a) -> {
            switch (m.getName()) {
                case "getServletPath":
                case "getRequestURI": return path;
                case "getPathInfo": return null;
                case "getContextPath": return "";
                case "getMethod": return method;
                case "getSession": return s;
                case "getHeader": return headers.get((String) a[0]);
                case "getAttribute": return attributes.get((String) a[0]);
                default: throw new AssertionError(m.getName());
            }
        });
        HttpServletResponse resp = proxy(HttpServletResponse.class, (p, m, a) -> {
            if ("getOutputStream".equals(m.getName())) {
                return new Out(body);
            }
            if ("getWriter".equals(m.getName())) {
                return new PrintWriter(body, true, StandardCharsets.UTF_8) {
                    @Override
                    public void write(String text) {
                        super.write(text);
                        flush();
                    }
                };
            }
            answer.put(a.length == 2 ? (String) a[0] : m.getName(), a[a.length - 1]);
            return null;
        });
        JiraEnvironment env = new JiraEnvironment() {
            @Override
            public ApplicationUser currentUser() {
                return user == null ? null : proxy(ApplicationUser.class, (p, m, a) -> user);
            }

            @Override
            public boolean isRecoveryAdmin(ApplicationUser u) {
                return recoveryAdmin;
            }

            @Override
            public Collection<String> groups(ApplicationUser u) {
                return groups;
            }
        };
        MfaSettings settings = new MfaSettings(true, Set.of(), Set.of("exempt-group"), Set.of("monitor"), 14, MfaSettings.BasicAuthPolicy.BLOCK,
                Set.of("robot"), "", Set.of(), "", "Jira", 5, 15);
        if (filter == null) {
            filter = new HoldingFilter(env, settings, cutoffs, HOLD, () -> clock, proxy(Logger.class, (p, m, a) -> {
                logged.add(m.getName());
                return null;
            }));
        }
        boolean[] passed = {false};
        filter.doFilter(req, resp, (rq, rs) -> passed[0] = true);
        assertEquals(passed[0] ? null : 503, answer.get("setStatus"));
        return passed[0];
    }

    private static final class Out extends ServletOutputStream {
        private final ByteArrayOutputStream out;

        Out(ByteArrayOutputStream out) {
            this.out = out;
        }

        @Override
        public boolean isReady() {
            return true;
        }

        @Override
        public void setWriteListener(WriteListener listener) {
            throw new UnsupportedOperationException();
        }

        @Override
        public void write(int b) {
            out.write(b);
        }
    }

    @Test
    void holdsASessionThatHasPassedOnlyThePassword() throws Exception {
        assertFalse(passes(PAGE));
        assertEquals(HoldingFilter.RETRY_SECONDS, answer.get("Retry-After"));
        assertTrue(body.toString(StandardCharsets.UTF_8).contains("http-equiv=\"refresh\""), "a page reloads by itself");
        assertFalse(passes("/rest/api/2/myself"));
        assertEquals("application/json;charset=UTF-8", answer.get("setContentType"));
        method = "POST";
        assertFalse(passes(PAGE));
        assertEquals("application/json;charset=UTF-8", answer.get("setContentType"), "a form must not be sent again by a reload");
    }

    @Test
    void passesAVerifiedSessionUnlessAFactorChangedOrAnAdministratorResetTheUser() throws Exception {
        session.put(MfaService.S_VERIFIED, VerifiedMark.create("anna", CHANGED));
        assertTrue(passes(PAGE));
        session.put(MfaService.S_VERIFIED, VerifiedMark.create("anna", CHANGED - 1));
        assertFalse(passes(PAGE));
        session.put(MfaService.S_VERIFIED, VerifiedMark.create("anna", CHANGED));
        sessionCreated = RESET - 1;
        assertFalse(passes(PAGE));
        assertFalse(passes("/login.jsp"), "a session from before the reset must end, not continue on an open path");
    }

    @Test
    void trustsNoMarkWhenTheLastChangesAreUnknown() throws Exception {
        session.put(MfaService.S_VERIFIED, VerifiedMark.create("anna", Long.MAX_VALUE));
        assertTrue(passes(PAGE));
        cutoffs = null;
        filter = null;
        assertFalse(passes(PAGE));
    }

    @Test
    void passesAUserWhoNeededNoSecondFactorMomentsAgo() throws Exception {
        session.put(MfaFilter.S_NONE_UNTIL, "anna|" + (System.currentTimeMillis() + 60_000L));
        assertTrue(passes(PAGE));
        session.put(MfaFilter.S_NONE_UNTIL, "anna|" + (System.currentTimeMillis() - 1L));
        assertFalse(passes(PAGE));
    }

    @Test
    void passesTokensOAuthTheRecoveryAccountAndAnonymousVisitors() throws Exception {
        for (String attribute : List.of(MfaFilter.PAT_ATTRIBUTE, MfaFilter.OAUTH_ATTRIBUTE)) {
            attributes.put(attribute, Boolean.TRUE);
            assertTrue(passes(PAGE), attribute);
            attributes.clear();
        }
        headers.put("Authorization", "Bearer invalid");
        assertFalse(passes(PAGE), "the header alone proves nothing");
        headers.clear();
        recoveryAdmin = true;
        assertTrue(passes(PAGE));
        recoveryAdmin = false;
        user = null;
        assertTrue(passes(PAGE));
    }

    @Test
    void passesBasicOnlyForAllowListedUsersWhosePasswordWasChecked() throws Exception {
        for (String name : List.of("anna", "robot")) {
            user = name;
            headers.put("Authorization", "Basic " + Base64.getEncoder().encodeToString((name + ":x").getBytes(StandardCharsets.UTF_8)));
            attributes.clear();
            assertFalse(passes(PAGE), name);
            attributes.put(MfaFilter.SERAPH_AUTH_STATUS, MfaFilter.SERAPH_LOGIN_SUCCESS);
            assertEquals("robot".equals(name), passes(PAGE), name);
        }
    }

    @Test
    void keepsLoginAndStaticFilesOpenButNotTheMissingPagesOfTheApp() throws Exception {
        assertTrue(passes("/login.jsp"));
        assertTrue(passes("/download/resources/x/y.css"));
        assertFalse(passes("/plugins/servlet/mfa/verify"));
        assertFalse(passes("/download/resources/%2e%2e/secure/Dashboard.jspa"));
    }

    @Test
    void passesExemptUsersWithBasicAndWithASession() throws Exception {
        user = "monitor";
        assertTrue(passes(PAGE), "exempt by name");
        user = "anna";
        groups = List.of("Exempt-Group");
        assertTrue(passes(PAGE), "exempt by group");
        sessionCreated = RESET - 1;
        assertFalse(passes(PAGE), "an administrator's reset ends the session of an exempt user, too");
        headers.put("Authorization", "Basic " + Base64.getEncoder().encodeToString("anna:x".getBytes(StandardCharsets.UTF_8)));
        assertFalse(passes(PAGE), "a password nobody checked leaves it a request of the session");
        attributes.put(MfaFilter.SERAPH_AUTH_STATUS, MfaFilter.SERAPH_LOGIN_SUCCESS);
        assertTrue(passes(PAGE), "Basic needs no session");
        cutoffs = null;
        filter = null;
        assertTrue(passes(PAGE), "Basic needs no session");
        headers.clear();
        sessionCreated = RESET;
        assertFalse(passes(PAGE), "it is unknown whether the session had to end");
    }

    @Test
    void stopsHoldingWhenTheNewVersionDoesNotStartAndSaysSoOnce() throws Exception {
        assertFalse(passes(PAGE));
        clock += HOLD - 1;
        assertFalse(passes(PAGE));
        assertEquals(List.of(), logged);
        clock++;
        assertTrue(passes(PAGE));
        clock--;
        assertTrue(passes(PAGE), "the hold does not come back");
        assertEquals(List.of("error"), logged);
    }
}
