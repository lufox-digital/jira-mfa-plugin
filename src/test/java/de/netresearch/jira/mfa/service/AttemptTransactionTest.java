package de.netresearch.jira.mfa.service;

import com.atlassian.activeobjects.external.ActiveObjects;
import com.atlassian.jira.transaction.Transaction;
import de.netresearch.jira.mfa.core.AttemptLimiter.Snapshot;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AttemptTransactionTest {
    private final List<String> calls = new ArrayList<>();
    private final Snapshot prior = new Snapshot(1, List.of(1L), 0, 100);
    private final Snapshot next = new Snapshot(0, List.of(1L, 2L), 0, 101);

    private MfaStore store(boolean independent, boolean failInsert) {
        ClassLoader loader = getClass().getClassLoader();
        ActiveObjects ao = (ActiveObjects) Proxy.newProxyInstance(loader, new Class<?>[]{ActiveObjects.class},
                (proxy, method, args) -> {
                    if ("deleteWithSQL".equals(method.getName())) {
                        if ("ID = ?".equals(args[1])) {
                            calls.add("delete");
                        }
                        return 1;
                    }
                    if ("create".equals(method.getName())) {
                        calls.add("insert");
                        if (failInsert) {
                            throw new IllegalStateException("failed insert");
                        }
                        return null;
                    }
                    throw new AssertionError(method);
                });
        return new MfaStore(ao) {
            @Override
            Transaction beginAttemptTransaction() {
                calls.add("begin");
                return (Transaction) Proxy.newProxyInstance(loader, new Class<?>[]{Transaction.class},
                        (proxy, method, args) -> {
                            if ("isNewTransaction".equals(method.getName())) {
                                return independent;
                            }
                            calls.add(method.getName());
                            return null;
                        });
            }
        };
    }

    @Test
    void replacementCommitsBeforeAdmission() {
        assertTrue(store(true, false).replace("u", prior, next));
        assertEquals(List.of("begin", "delete", "insert", "commit", "finallyRollbackIfNotCommitted"), calls);
    }

    @Test
    void insertFailureRollsBackTheDelete() {
        MfaStore store = store(true, true);
        assertThrows(IllegalStateException.class, () -> store.replace("u", prior, next));
        assertEquals(List.of("begin", "delete", "insert", "finallyRollbackIfNotCommitted"), calls);
    }

    @Test
    void noOpTransactionCannotDeleteThePreviousWindow() {
        MfaStore store = store(false, false);
        assertThrows(IllegalStateException.class, () -> store.replace("u", prior, next));
        assertEquals(List.of("begin", "finallyRollbackIfNotCommitted"), calls);
    }
}
