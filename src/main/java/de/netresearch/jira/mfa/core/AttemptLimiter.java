package de.netresearch.jira.mfa.core;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** A rolling attempt window. Store updates must be atomic across all Jira nodes. */
public final class AttemptLimiter {
    public interface Store {
        /** Returns null if there is no state. */
        Snapshot read(String key);

        /** Publish only if the previously read version is still current, including absence. */
        boolean replace(String key, Snapshot previous, Snapshot next);

        void clear(String key);
    }

    /** The store supplies a fresh version on each write. Times are epoch milliseconds. */
    public static final class Snapshot {
        public final int version;
        public final List<Long> attempts;
        public final long lockedUntil;
        public final long expiresAt;

        public Snapshot(int version, List<Long> attempts, long lockedUntil, long expiresAt) {
            this.version = version;
            this.attempts = List.copyOf(attempts);
            this.lockedUntil = lockedUntil;
            this.expiresAt = expiresAt;
        }
    }

    private static final Logger LOG = LoggerFactory.getLogger(AttemptLimiter.class);

    private final int maxFailures;
    private final long retentionMillis;
    private final Duration window;
    private final Duration lockout;
    private final Clock clock;
    private final Store store;

    public AttemptLimiter(int maxFailures, Duration window, Duration lockout, Clock clock, Store store) {
        // A configurable account window can grow while failures are live. Keep the
        // latest snapshot for at least one month, without retaining address history.
        this(maxFailures, window, lockout, clock, store, Duration.ofDays(30));
    }

    public AttemptLimiter(int maxFailures, Duration window, Duration lockout, Clock clock, Store store,
                          Duration minimumRetention) {
        if (maxFailures < 1) {
            throw new IllegalArgumentException("maxFailures must be >= 1");
        }
        this.maxFailures = maxFailures;
        this.retentionMillis = Math.max(window.toMillis(), minimumRetention.toMillis());
        this.window = window;
        this.lockout = lockout;
        this.clock = clock;
        this.store = store;
    }

    public Instant lockedUntil(String key) {
        Snapshot s = store.read(key);
        return s != null && s.lockedUntil > clock.millis() ? Instant.ofEpochMilli(s.lockedUntil) : null;
    }

    public enum Admission {
        REFUSED,
        ADMITTED,
        /** This attempt used up the allowance. A correct answer can still lift the lockout. */
        ADMITTED_LAST
    }

    /** Count before verification. A concurrent write requires recomputing from the winner's state. */
    public Admission tryBegin(String key) {
        for (int retry = 0; retry < 16; retry++) {
            Snapshot previous = store.read(key);
            long now = clock.millis();
            if (previous != null && previous.lockedUntil > now) {
                return Admission.REFUSED;
            }
            List<Long> attempts = recentAttempts(previous, now);
            attempts.add(now);
            boolean last = attempts.size() >= maxFailures;
            long expiry = last ? now + lockout.toMillis() : Collections.max(attempts) + retentionMillis;
            Snapshot next = last ? new Snapshot(0, List.of(), expiry, expiry)
                    : new Snapshot(0, attempts, 0, expiry);
            if (store.replace(key, previous, next)) {
                return last ? Admission.ADMITTED_LAST : Admission.ADMITTED;
            }
        }
        // Never check an uncounted attempt under sustained contention.
        return Admission.REFUSED;
    }

    private List<Long> recentAttempts(Snapshot previous, long now) {
        List<Long> recent = new ArrayList<>();
        if (previous != null && previous.expiresAt > now) {
            for (long at : previous.attempts) {
                if (at > now - window.toMillis()) {
                    recent.add(at);
                }
            }
        }
        return recent;
    }

    public void recordSuccess(String key) {
        // Verification already succeeded and may have consumed a one-time credential.
        // Leave the conservative count in place if only cleanup failed.
        try {
            store.clear(key);
        } catch (RuntimeException e) {
            LOG.warn("Could not clear the attempt window after successful MFA verification ({})",
                    e.getClass().getSimpleName());
        }
    }

    public void reset(String key) {
        store.clear(key);
    }
}
