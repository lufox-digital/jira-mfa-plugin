package de.netresearch.jira.mfa.ao;

import net.java.ao.Entity;
import net.java.ao.Preload;
import net.java.ao.schema.Indexed;
import net.java.ao.schema.NotNull;
import net.java.ao.schema.StringLength;
import net.java.ao.schema.Table;
import net.java.ao.schema.Unique;

/** Immutable attempt window. Replacing the row assigns a new ID for optimistic concurrency. */
@Preload
@Table("ATTEMPT")
public interface MfaAttempt extends Entity {
    @NotNull
    @Unique
    String getBucketKey();
    void setBucketKey(String key);

    @StringLength(StringLength.UNLIMITED)
    String getAttempts();
    void setAttempts(String attempts);

    long getLockedUntil();
    void setLockedUntil(long lockedUntil);

    @Indexed
    long getExpiresAt();
    void setExpiresAt(long expiresAt);
}
