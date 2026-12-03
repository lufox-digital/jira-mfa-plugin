package de.netresearch.jira.mfa.service;

import com.atlassian.plugin.spring.scanner.annotation.imports.ComponentImport;
import com.atlassian.sal.api.pluginsettings.PluginSettings;
import com.atlassian.sal.api.pluginsettings.PluginSettingsFactory;
import de.netresearch.jira.mfa.core.MfaSettings;
import de.netresearch.jira.mfa.core.RelyingParties;

import javax.inject.Inject;
import javax.inject.Named;
import java.util.LinkedHashSet;
import java.util.Set;

/** Reads and writes {@link MfaSettings} in Jira's global plugin settings. */
@Named
public class SettingsStore {
    private static final org.slf4j.Logger LOG = org.slf4j.LoggerFactory.getLogger(SettingsStore.class);
    private static final String NS = "de.netresearch.jira.mfa.";

    private final PluginSettingsFactory factory;
    private volatile MfaSettings cached;
    private volatile long loadedAt;
    /** Other Data Center nodes see a saved change within this time. */
    static final long TTL_MILLIS = 30_000L;

    @Inject
    public SettingsStore(@ComponentImport PluginSettingsFactory factory) {
        this.factory = factory;
    }

    public MfaSettings get() {
        MfaSettings c = cached;
        if (c != null && System.currentTimeMillis() - loadedAt < TTL_MILLIS) {
            return c;
        }
        // Reload under the lock save() holds, re-checking after acquiring it, so a
        // reload that started before a save cannot overwrite the saved settings.
        synchronized (this) {
            long now = System.currentTimeMillis();
            if (cached != null && now - loadedAt < TTL_MILLIS) {
                return cached;
            }
            try {
                cached = load();
            } catch (RuntimeException e) {
                if (cached == null) {
                    throw e;
                }
                // keep the last known settings rather than failing every request
                LOG.error("cannot reload the MFA settings; keeping the previous ones", e);
            }
            loadedAt = now;
            return cached;
        }
    }

    private MfaSettings load() {
        PluginSettings ps = factory.createGlobalSettings();
        MfaSettings d = MfaSettings.defaults();
        return new MfaSettings(
                bool(ps, "enabled", d.enabled),
                MfaSettings.parseList(str(ps, "enforcedGroups", "")),
                MfaSettings.parseList(str(ps, "exemptGroups", "")),
                MfaSettings.parseList(str(ps, "exemptUsers", "")),
                integer(ps, "graceDays", d.graceDays),
                MfaSettings.BasicAuthPolicy.valueOf(str(ps, "basicAuthPolicy", d.basicAuthPolicy.name())),
                MfaSettings.parseList(str(ps, "basicAuthAllowedUsers", "")),
                str(ps, "rpId", d.rpId),
                relatedOrigins(str(ps, "relatedOrigins", "")),
                str(ps, "legacyRpId", d.legacyRpId),
                noticeDeadline(str(ps, "noticeDeadline", d.noticeDeadline)),
                str(ps, "issuer", d.issuer),
                integer(ps, "maxFailures", d.maxFailures),
                integer(ps, "lockoutMinutes", d.lockoutMinutes));
    }

    public synchronized void save(MfaSettings s) {
        PluginSettings ps = factory.createGlobalSettings();
        ps.put(NS + "enabled", Boolean.toString(s.enabled));
        ps.put(NS + "enforcedGroups", MfaSettings.formatList(s.enforcedGroups));
        ps.put(NS + "exemptGroups", MfaSettings.formatList(s.exemptGroups));
        ps.put(NS + "exemptUsers", MfaSettings.formatList(s.exemptUsers));
        ps.put(NS + "graceDays", Integer.toString(s.graceDays));
        ps.put(NS + "basicAuthPolicy", s.basicAuthPolicy.name());
        ps.put(NS + "basicAuthAllowedUsers", MfaSettings.formatList(s.basicAuthAllowedUsers));
        ps.put(NS + "rpId", s.rpId);
        ps.put(NS + "relatedOrigins", MfaSettings.formatList(s.relatedOrigins));
        ps.put(NS + "legacyRpId", s.legacyRpId);
        ps.put(NS + "noticeDeadline", s.noticeDeadline);
        ps.put(NS + "issuer", s.issuer);
        ps.put(NS + "maxFailures", Integer.toString(s.maxFailures));
        ps.put(NS + "lockoutMinutes", Integer.toString(s.lockoutMinutes));
        cached = s;
        loadedAt = System.currentTimeMillis();
    }

    /** Entries were validated when saved; one that no longer is valid is left out rather than trusted. */
    private static Set<String> relatedOrigins(String stored) {
        Set<String> out = new LinkedHashSet<>();
        for (String raw : MfaSettings.parseList(stored)) {
            try {
                out.add(RelyingParties.relatedOrigin(raw));
            } catch (RelyingParties.InvalidSettingException e) {
                LOG.error("ignoring a stored related origin: {}", e.getMessage());
            }
        }
        return out;
    }

    /** Validated when saved; a value that no longer parses means no notice rather than an error on every sign-in. */
    private static String noticeDeadline(String stored) {
        try {
            return RelyingParties.noticeDeadline(stored);
        } catch (RelyingParties.InvalidSettingException e) {
            LOG.error("ignoring the stored notice deadline: {}", e.getMessage());
            return "";
        }
    }

    private static String str(PluginSettings ps, String key, String def) {
        Object v = ps.get(NS + key);
        return v instanceof String ? (String) v : def;
    }

    private static boolean bool(PluginSettings ps, String key, boolean def) {
        Object v = ps.get(NS + key);
        return v instanceof String ? Boolean.parseBoolean((String) v) : def;
    }

    private static int integer(PluginSettings ps, String key, int def) {
        Object v = ps.get(NS + key);
        try {
            return v instanceof String ? Integer.parseInt((String) v) : def;
        } catch (NumberFormatException e) {
            return def;
        }
    }
}
