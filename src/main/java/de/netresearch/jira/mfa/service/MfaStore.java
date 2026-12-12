package de.netresearch.jira.mfa.service;

import com.atlassian.activeobjects.external.ActiveObjects;
import com.atlassian.jira.transaction.Transaction;
import com.atlassian.jira.transaction.Txn;
import com.atlassian.plugin.spring.scanner.annotation.imports.ComponentImport;
import de.netresearch.jira.mfa.ao.MfaAttempt;
import de.netresearch.jira.mfa.ao.MfaPasskey;
import de.netresearch.jira.mfa.ao.MfaRecoveryCode;
import de.netresearch.jira.mfa.ao.MfaUser;
import de.netresearch.jira.mfa.core.AttemptLimiter;
import de.netresearch.jira.mfa.core.AttemptLimiter.Snapshot;
import net.java.ao.DBParam;
import net.java.ao.Query;
import org.apache.commons.codec.binary.Hex;

import javax.inject.Inject;
import javax.inject.Named;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Collectors;

/** Active Objects persistence for MFA state. */
@Named
public class MfaStore implements AttemptLimiter.Store {
    private static final String USER_KEY = "USER_KEY";
    private static final String BY_USER = USER_KEY + " = ?";
    private final ActiveObjects ao;
    private final AtomicLong nextCleanup = new AtomicLong();

    @Inject
    public MfaStore(@ComponentImport ActiveObjects ao) {
        this.ao = ao;
    }

    // Fixed-width, case-sensitive identity even on databases with case-insensitive collations.
    private static String bucket(String key) {
        try {
            return Hex.encodeHexString(MessageDigest.getInstance("SHA-256").digest(key.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public Snapshot read(String key) {
        MfaAttempt[] rows = ao.find(MfaAttempt.class, Query.select().where("BUCKET_KEY = ?", bucket(key)));
        if (rows.length == 0) {
            return null;
        }
        MfaAttempt row = rows[0];
        List<Long> times = new ArrayList<>();
        if (row.getLockedUntil() == 0) {
            for (String value : row.getAttempts().split(",")) {
                times.add(Long.parseLong(value));
            }
        }
        return new Snapshot(row.getID(), times, row.getLockedUntil(), row.getExpiresAt());
    }

    @Override
    public boolean replace(String key, Snapshot previous, Snapshot next) {
        long now = System.currentTimeMillis();
        long due = nextCleanup.get();
        if (now >= due && nextCleanup.compareAndSet(due, now + 60_000)) {
            ao.deleteWithSQL(MfaAttempt.class, "EXPIRES_AT <= ?", now);
        }
        String id = bucket(key);
        String times = next.attempts.stream().map(Object::toString).collect(Collectors.joining(","));
        try {
            return replaceInTransaction(id, previous, next, times);
        } catch (RuntimeException e) {
            // PostgreSQL aborts a transaction on unique conflict. Read the winner only after rollback.
            if (previous == null && read(key) != null) {
                return false;
            }
            throw e;
        }
    }

    // Jira's Active Objects transaction callback can be a no-op (JRASERVER-25808).
    // We must own the commit before admitting the attempt or retrying a failed insert.
    Transaction beginAttemptTransaction() {
        return Txn.begin();
    }

    private boolean replaceInTransaction(String id, Snapshot previous, Snapshot next, String times) {
        Transaction txn = beginAttemptTransaction();
        try {
            if (!txn.isNewTransaction()) {
                throw new IllegalStateException("MFA attempts require an independent Jira transaction");
            }
            // The version prevents stale deletes. The unique key serializes first writes.
            if (previous != null && !deleteVersion(previous)) {
                return false;
            }
            ao.create(MfaAttempt.class, new DBParam("BUCKET_KEY", id), new DBParam("ATTEMPTS", times),
                    new DBParam("LOCKED_UNTIL", next.lockedUntil), new DBParam("EXPIRES_AT", next.expiresAt));
            txn.commit();
            return true;
        } finally {
            txn.finallyRollbackIfNotCommitted();
        }
    }

    private boolean deleteVersion(Snapshot snapshot) {
        return ao.deleteWithSQL(MfaAttempt.class, "ID = ?", snapshot.version) == 1;
    }

    @Override
    public void clear(String key) {
        for (int retry = 0; retry < 16; retry++) {
            Snapshot current = read(key);
            if (current == null || deleteVersion(current)) {
                return;
            }
        }
        throw new IllegalStateException("Could not clear the MFA attempt window");
    }

    public Optional<MfaUser> findUser(String userKey) {
        MfaUser[] found = ao.find(MfaUser.class, Query.select().where(BY_USER, userKey));
        return found.length == 0 ? Optional.empty() : Optional.of(found[0]);
    }

    /**
     * The state row inside a write transaction. The row is created beforehand by
     * {@link #getOrCreateUser} in a transaction of its own: a failed insert inside
     * an enclosing transaction would abort it on PostgreSQL.
     */
    private MfaUser existingUser(String userKey) {
        return findUser(userKey).orElseThrow(() -> new IllegalStateException("no MFA state row for " + userKey));
    }

    /**
     * Returns the state row, creating it when missing. Call it outside other
     * transactions (see {@link #existingUser}). A new row has no grace
     * period yet (first seen = 0); {@link #startGrace} starts it.
     * Parallel first requests of a user race on the unique user key; the loser
     * reads the winner's row instead of failing.
     */
    public MfaUser getOrCreateUser(String userKey) {
        Optional<MfaUser> existing = findUser(userKey);
        if (existing.isPresent()) {
            return existing.get();
        }
        try {
            return ao.executeInTransaction(() -> findUser(userKey).orElseGet(() ->
                    ao.create(MfaUser.class, new DBParam(USER_KEY, userKey), new DBParam("FIRST_SEEN", 0L))));
        } catch (RuntimeException e) {
            return findUser(userKey).orElseThrow(() -> e);
        }
    }

    /** Starts the user's grace period at {@code now} unless it has started already; returns its start. */
    public long startGrace(String userKey, long now) {
        MfaUser u = getOrCreateUser(userKey);
        if (u.getFirstSeen() > 0) {
            return u.getFirstSeen();
        }
        return ao.executeInTransaction(() -> {
            MfaUser row = findUser(userKey).orElseThrow(IllegalStateException::new);
            if (row.getFirstSeen() == 0) {
                row.setFirstSeen(now);
                row.save();
            }
            return row.getFirstSeen();
        });
    }

    public Optional<MfaUser> findUserByHandle(String handle) {
        MfaUser[] found = ao.find(MfaUser.class, Query.select().where("USER_HANDLE = ?", handle));
        return found.length == 0 ? Optional.empty() : Optional.of(found[0]);
    }

    public void setTotp(String userKey, String encryptedSecret, long lastStep) {
        getOrCreateUser(userKey);
        ao.executeInTransaction(() -> {
            MfaUser u = existingUser(userKey);
            u.setTotpSecret(encryptedSecret);
            u.setTotpLastStep(lastStep);
            u.save();
            return null;
        });
    }

    public void setTotpLastStep(String userKey, long step) {
        ao.executeInTransaction(() -> {
            findUser(userKey).ifPresent(u -> {
                u.setTotpLastStep(step);
                u.save();
            });
            return null;
        });
    }

    public void setUserHandle(String userKey, String handle) {
        getOrCreateUser(userKey);
        ao.executeInTransaction(() -> {
            MfaUser u = existingUser(userKey);
            u.setUserHandle(handle);
            u.save();
            return null;
        });
    }

    public List<MfaPasskey> passkeys(String userKey) {
        return Arrays.asList(ao.find(MfaPasskey.class, Query.select().where(BY_USER, userKey).order("ID")));
    }

    public Optional<MfaPasskey> passkeyByCredentialId(String credentialId) {
        MfaPasskey[] found = ao.find(MfaPasskey.class, Query.select().where("CREDENTIAL_ID = ?", credentialId));
        return found.length == 0 ? Optional.empty() : Optional.of(found[0]);
    }

    public List<MfaPasskey> passkeysByCredentialId(String credentialId) {
        return Arrays.asList(ao.find(MfaPasskey.class, Query.select().where("CREDENTIAL_ID = ?", credentialId)));
    }

    public void addPasskey(String userKey, String credentialId, String rpId, String publicKeyCose, long signatureCount,
                           String label, long now) {
        ao.executeInTransaction(() -> ao.create(MfaPasskey.class,
                new DBParam(USER_KEY, userKey),
                new DBParam("CREDENTIAL_ID", credentialId),
                new DBParam("RP_ID", rpId),
                new DBParam("PUBLIC_KEY_COSE", publicKeyCose),
                new DBParam("SIGNATURE_COUNT", signatureCount),
                new DBParam("LABEL", label),
                new DBParam("CREATED", now),
                new DBParam("LAST_USED", 0L)));
    }

    public void updatePasskeyUse(String credentialId, long signatureCount, long now) {
        ao.executeInTransaction(() -> {
            for (MfaPasskey p : passkeysByCredentialId(credentialId)) {
                p.setSignatureCount(signatureCount);
                p.setLastUsed(now);
                p.save();
            }
            return null;
        });
    }

    private MfaPasskey ownedPasskey(String userKey, int id) {
        MfaPasskey p = ao.get(MfaPasskey.class, id);
        return p != null && userKey.equals(p.getUserKey()) ? p : null;
    }

    public boolean renamePasskey(String userKey, int id, String label) {
        return ao.executeInTransaction(() -> {
            MfaPasskey p = ownedPasskey(userKey, id);
            if (p == null) {
                return false;
            }
            p.setLabel(label);
            p.save();
            return true;
        });
    }

    public boolean deletePasskey(String userKey, int id) {
        return ao.executeInTransaction(() -> {
            MfaPasskey p = ownedPasskey(userKey, id);
            if (p == null) {
                return false;
            }
            ao.delete(p);
            return true;
        });
    }

    public List<MfaRecoveryCode> recoveryCodes(String userKey) {
        return Arrays.asList(ao.find(MfaRecoveryCode.class, Query.select().where(BY_USER, userKey)));
    }

    public void replaceRecoveryCodes(String userKey, List<String> hashes) {
        ao.executeInTransaction(() -> {
            ao.deleteWithSQL(MfaRecoveryCode.class, BY_USER, userKey);
            for (String h : hashes) {
                ao.create(MfaRecoveryCode.class, new DBParam(USER_KEY, userKey), new DBParam("CODE_HASH", h));
            }
            return null;
        });
    }

    /** Deletes one recovery code; returns false if it was already consumed concurrently. */
    public boolean consumeRecoveryCode(int id) {
        return ao.executeInTransaction(() -> ao.deleteWithSQL(MfaRecoveryCode.class, "ID = ?", id) == 1);
    }

    /** Removes every factor and recovery code, clears the grace period and invalidates verified sessions. */
    public void resetUser(String userKey, long now) {
        ao.executeInTransaction(() -> {
            ao.deleteWithSQL(MfaPasskey.class, BY_USER, userKey);
            ao.deleteWithSQL(MfaRecoveryCode.class, BY_USER, userKey);
            ao.deleteWithSQL(MfaUser.class, BY_USER, userKey);
            // FIRST_SEEN 0: the grace period starts at the user's next request as an enforced user
            ao.create(MfaUser.class, new DBParam(USER_KEY, userKey), new DBParam("FIRST_SEEN", 0L),
                    new DBParam("FACTORS_CHANGED", now), new DBParam("RESET_AT", now));
            return null;
        });
    }

    /** {last factor change, last admin reset}, both 0 when unknown. */
    public long[] sessionCutoffs(String userKey) {
        return findUser(userKey).map(u -> new long[]{u.getFactorsChanged(), u.getResetAt()}).orElse(new long[]{0L, 0L});
    }

    /** Records a factor removal; {@code clearGrace} resets the grace period to "not started". */
    public void setFactorsChanged(String userKey, long now, boolean clearGrace) {
        getOrCreateUser(userKey);
        ao.executeInTransaction(() -> {
            MfaUser u = existingUser(userKey);
            u.setFactorsChanged(now);
            if (clearGrace) {
                u.setFirstSeen(0L);
            }
            u.save();
            return null;
        });
    }

    public void removeTotp(String userKey) {
        ao.executeInTransaction(() -> {
            findUser(userKey).ifPresent(u -> {
                u.setTotpSecret(null);
                u.setTotpLastStep(0);
                u.save();
            });
            return null;
        });
    }

    /** Every state row by user key, in one query (administrators' overview). */
    public Map<String, MfaUser> allUsers() {
        Map<String, MfaUser> m = new HashMap<>();
        for (MfaUser u : ao.find(MfaUser.class)) {
            m.put(u.getUserKey(), u);
        }
        return m;
    }

    /** The stored relying party ID (null if none) of every passkey per user key, in one query. */
    public Map<String, List<String>> passkeyRpIds() {
        Map<String, List<String>> m = new HashMap<>();
        for (MfaPasskey p : ao.find(MfaPasskey.class, Query.select("ID, " + USER_KEY + ", RP_ID"))) {
            m.computeIfAbsent(p.getUserKey(), k -> new ArrayList<>()).add(p.getRpId());
        }
        return m;
    }

    /** Number of unused recovery codes per user key, in one query. */
    public Map<String, Integer> recoveryCodeCounts() {
        Map<String, Integer> m = new HashMap<>();
        for (MfaRecoveryCode c : ao.find(MfaRecoveryCode.class, Query.select("ID, " + USER_KEY))) {
            m.merge(c.getUserKey(), 1, Integer::sum);
        }
        return m;
    }

    public int countEnrolledUsers() {
        int totp = ao.count(MfaUser.class, Query.select().where("TOTP_SECRET IS NOT NULL"));
        return totp;
    }
}
