package de.netresearch.jira.mfa.core;

import com.atlassian.jira.user.ApplicationUser;
import de.netresearch.jira.mfa.ao.MfaRecoveryCode;
import de.netresearch.jira.mfa.ao.MfaUser;
import de.netresearch.jira.mfa.core.AttemptLimiter.Admission;
import de.netresearch.jira.mfa.core.AttemptLimiter.Snapshot;
import de.netresearch.jira.mfa.service.AuditLogger;
import de.netresearch.jira.mfa.service.MfaService;
import de.netresearch.jira.mfa.service.MfaStore;
import de.netresearch.jira.mfa.service.SettingsStore;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

class AttemptLimiterTest {
    static final class MutableClock extends Clock {
        volatile Instant now = Instant.parse("2026-11-07T10:00:00Z");

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }

    // Reads and writes are separate so concurrent nodes can race on the same version.
    private static class SharedStore extends MfaStore {
        private final Map<String, Snapshot> rows = new HashMap<>();
        private int version;
        private boolean rejectWrites;
        boolean rejectCleanup;

        SharedStore() {
            super(null);
        }

        @Override
        public synchronized Snapshot read(String key) {
            return rows.get(key);
        }

        @Override
        public synchronized boolean replace(String key, Snapshot previous, Snapshot next) {
            if (rejectWrites || rows.get(key) != previous) {
                return false;
            }
            rows.put(key, new Snapshot(++version, next.attempts, next.lockedUntil, next.expiresAt));
            return true;
        }

        @Override
        public synchronized void clear(String key) {
            if (rejectCleanup) {
                throw new IllegalStateException("cleanup unavailable");
            }
            rows.remove(key);
        }
    }

    private final MutableClock clock = new MutableClock();
    private final SharedStore store = new SharedStore();
    private final AttemptLimiter limiter = node();

    private AttemptLimiter node() {
        return new AttemptLimiter(3, Duration.ofMinutes(15), Duration.ofMinutes(10), clock, store);
    }

    @Test
    void countsAndLocksSurviveRestartAndClearAcrossNodes() {
        assertEquals(Admission.ADMITTED, node().tryBegin("u"));
        assertEquals(Admission.ADMITTED, limiter.tryBegin("u"));
        assertEquals(Admission.ADMITTED_LAST, node().tryBegin("u"));
        assertEquals(limiter.lockedUntil("u"), node().lockedUntil("u"));
        assertEquals(Admission.REFUSED, node().tryBegin("u"));
        node().reset("u");
        assertNull(limiter.lockedUntil("u"));
    }

    @Test
    void neverAdmitsAnAttemptWithoutCommittingIt() {
        store.rejectWrites = true;
        assertEquals(Admission.REFUSED, node().tryBegin("u"));
        assertNull(store.read("u"));
    }

    @Test
    void increasingTheWindowKeepsLiveFailuresPastTheOldCleanupDeadline() {
        assertEquals(Admission.ADMITTED, limiter.tryBegin("u"));
        clock.now = clock.now.plus(Duration.ofMinutes(5));
        AttemptLimiter changed = new AttemptLimiter(2, Duration.ofMinutes(30), Duration.ofMinutes(30), clock, store);
        clock.now = clock.now.plus(Duration.ofMinutes(11));
        assertTrue(store.read("u").expiresAt > clock.millis(), "cleanup must leave the window intact");
        assertEquals(Admission.ADMITTED_LAST, changed.tryBegin("u"));
    }

    @Test
    void failedCleanupPreservesSuccessButAdminResetStillReportsFailure() {
        limiter.tryBegin("u");
        store.rejectCleanup = true;
        limiter.recordSuccess("u");
        assertNotNull(store.read("u"), "cleanup failure leaves the count in place");
        assertThrows(IllegalStateException.class, () -> limiter.reset("u"));
    }

    @Test
    void aConsumedRecoveryCodeStillVerifiesIfCleanupFails() {
        ClassLoader loader = getClass().getClassLoader();
        ApplicationUser user = (ApplicationUser) Proxy.newProxyInstance(loader, new Class<?>[]{ApplicationUser.class},
                (p, method, args) -> "u");
        RecoveryCodes codes = new RecoveryCodes();
        String code = codes.generate().get(0);
        String hash = codes.hash(code);
        MfaRecoveryCode row = (MfaRecoveryCode) Proxy.newProxyInstance(loader, new Class<?>[]{MfaRecoveryCode.class},
                (p, method, args) -> "getID".equals(method.getName()) ? 1 : hash);
        SharedStore database = new SharedStore() {
            @Override
            public Optional<MfaUser> findUser(String key) {
                return Optional.empty();
            }

            @Override
            public List<MfaRecoveryCode> recoveryCodes(String key) {
                if (rejectCleanup) {
                    throw new IllegalStateException("database unavailable after consumption");
                }
                return List.of(row);
            }

            @Override
            public boolean consumeRecoveryCode(int id) {
                rejectCleanup = true;
                return true;
            }
        };
        SettingsStore settings = new SettingsStore(null) {
            @Override
            public MfaSettings get() {
                return MfaSettings.defaults();
            }
        };
        AuditLogger audit = new AuditLogger(null) {
            @Override
            public void log(Action action, ApplicationUser subject, Map<String, String> details) {
                assertEquals(Action.RECOVERY_CODE_USED, action);
                assertEquals("unknown", details.get("remaining"));
            }
        };
        MfaService service = new MfaService(database, settings, null, audit, null);
        assertEquals(MfaService.VerifyOutcome.OK, service.verifySecondStep(user, code, "192.0.2.1"));
        assertTrue(database.rejectCleanup, "the recovery code was consumed");
    }

    @Test
    void movingWindowDropsOnlyExpiredAttemptsAcrossNodes() {
        limiter.tryBegin("u");
        clock.now = clock.now.plus(Duration.ofMinutes(5));
        node().tryBegin("u");
        clock.now = clock.now.plus(Duration.ofMinutes(10));
        assertEquals(Admission.ADMITTED, node().tryBegin("u"));
        assertEquals(Admission.ADMITTED_LAST, limiter.tryBegin("u"));
    }

    @Test
    void addressBudgetIsSharedAndIndependentOfAccountResets() {
        MfaService first = new MfaService(store, null, null, null, null);
        MfaService second = new MfaService(store, null, null, null, null);
        for (int i = 0; i < 120; i++) {
            assertTrue((i % 2 == 0 ? first : second).allowRequest("192.0.2.1"));
        }
        limiter.reset("user:192.0.2.1");
        assertFalse(first.allowRequest("192.0.2.1"));
        assertFalse(second.allowRequest("192.0.2.1"));
        assertTrue(second.allowRequest("192.0.2.2"));
    }

    @Test
    void locksAfterMaxAttemptsAndUnlocksAfterLockout() {
        assertEquals(Admission.ADMITTED, limiter.tryBegin("u"));
        assertEquals(Admission.ADMITTED, limiter.tryBegin("u"));
        assertNull(limiter.lockedUntil("u"));
        assertEquals(Admission.ADMITTED_LAST, limiter.tryBegin("u"), "third attempt is checked and locks");
        assertEquals(clock.now.plus(Duration.ofMinutes(10)), limiter.lockedUntil("u"));
        assertEquals(Admission.REFUSED, limiter.tryBegin("u"));
        clock.now = clock.now.plus(Duration.ofMinutes(9));
        assertEquals(Admission.REFUSED, limiter.tryBegin("u"), "still locked");
        clock.now = clock.now.plus(Duration.ofMinutes(1));
        assertNull(limiter.lockedUntil("u"), "unlocked when the lockout has passed");
        assertEquals(Admission.ADMITTED, limiter.tryBegin("u"), "a fresh allowance after the lockout");
    }

    @Test
    void attemptsOutsideWindowDoNotCount() {
        limiter.tryBegin("u");
        limiter.tryBegin("u");
        clock.now = clock.now.plus(Duration.ofMinutes(16));
        assertEquals(Admission.ADMITTED, limiter.tryBegin("u"), "old attempts expired");
        assertNull(limiter.lockedUntil("u"));
    }

    @Test
    void successClearsAttemptsAndLockoutAndKeysAreIndependent() {
        limiter.tryBegin("u");
        limiter.tryBegin("u");
        assertEquals(Admission.ADMITTED_LAST, limiter.tryBegin("u"));
        limiter.recordSuccess("u");
        assertNull(limiter.lockedUntil("u"), "a correct last attempt lifts its own lockout");
        assertEquals(Admission.ADMITTED, limiter.tryBegin("u"));
        limiter.tryBegin("v");
        limiter.tryBegin("v");
        assertEquals(Admission.ADMITTED_LAST, limiter.tryBegin("v"));
        assertNull(limiter.lockedUntil("u"), "u is not affected by v");
    }

    @Test
    void resetUnlocks() {
        for (int i = 0; i < 3; i++) {
            limiter.tryBegin("u");
        }
        assertNotNull(limiter.lockedUntil("u"));
        limiter.reset("u");
        assertNull(limiter.lockedUntil("u"));
    }

    @Test
    void parallelAttemptsGetNoMoreThanTheAllowance() throws Exception {
        int threads = 64;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch start = new CountDownLatch(1);
        List<Future<Admission>> results = new ArrayList<>();
        try {
            for (int i = 0; i < threads; i++) {
                results.add(pool.submit(() -> {
                    start.await();
                    return node().tryBegin("u");
                }));
            }
            start.countDown();
            int admitted = 0;
            for (Future<Admission> f : results) {
                if (f.get(10, TimeUnit.SECONDS) != Admission.REFUSED) {
                    admitted++;
                }
            }
            assertEquals(3, admitted, "only maxFailures attempts may be checked");
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void reconfiguringKeepsRunningLockoutsAndCounts() {
        for (int i = 0; i < 3; i++) {
            limiter.tryBegin("u");
        }
        limiter.tryBegin("v");
        AttemptLimiter changed = new AttemptLimiter(2, Duration.ofMinutes(15), Duration.ofMinutes(30), clock, store);
        assertEquals(Admission.REFUSED, changed.tryBegin("u"), "the lockout survives a settings change");
        assertEquals(Admission.ADMITTED_LAST, changed.tryBegin("v"), "v's earlier attempt still counts, against the new limit");
    }

    @Test
    void rejectsNonsenseConfiguration() {
        assertThrows(IllegalArgumentException.class, () -> new AttemptLimiter(0, Duration.ofMinutes(1), Duration.ofMinutes(1), clock, store));
    }
}
