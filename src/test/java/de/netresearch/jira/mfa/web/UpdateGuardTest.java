package de.netresearch.jira.mfa.web;

import com.atlassian.plugin.Plugin;
import com.atlassian.plugin.event.PluginEventManager;
import com.atlassian.plugin.event.events.PluginDisabledEvent;
import com.atlassian.plugin.event.events.PluginEnabledEvent;
import com.atlassian.plugin.event.events.PluginUpgradingEvent;
import com.atlassian.plugin.impl.StaticPlugin;
import com.atlassian.plugin.servlet.ServletModuleManager;
import com.atlassian.plugin.servlet.descriptors.ServletFilterModuleDescriptor;
import com.atlassian.plugin.servlet.filter.FilterLocation;
import de.netresearch.jira.mfa.core.MfaSettings;
import de.netresearch.jira.mfa.service.JiraEnvironment;
import de.netresearch.jira.mfa.service.MfaService;
import de.netresearch.jira.mfa.service.SettingsStore;
import org.junit.jupiter.api.Test;

import javax.servlet.DispatcherType;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

class UpdateGuardTest {
    private final List<String> calls = new ArrayList<>();
    private ServletFilterModuleDescriptor added;
    private boolean enabled = true;
    private Map<String, long[]> cutoffs = Map.of("anna", new long[]{2L, 1L});

    private static <T> T proxy(Class<T> type, java.lang.reflect.InvocationHandler h) {
        return type.cast(Proxy.newProxyInstance(UpdateGuardTest.class.getClassLoader(), new Class<?>[]{type}, h));
    }

    private static Plugin plugin(String key) {
        StaticPlugin p = new StaticPlugin();
        p.setKey(key);
        return p;
    }

    private static final Plugin APP = plugin(MfaServletSupport.PLUGIN_KEY);
    private static final Plugin OTHER = plugin("other");

    private UpdateGuard guard() {
        ServletModuleManager servletModules = proxy(ServletModuleManager.class, (p, m, a) -> {
            calls.add(m.getName());
            if ("addFilterModule".equals(m.getName())) {
                added = (ServletFilterModuleDescriptor) a[0];
            }
            return null;
        });
        PluginEventManager events = proxy(PluginEventManager.class, (p, m, a) -> {
            calls.add(m.getName());
            return null;
        });
        SettingsStore settings = new SettingsStore(null) {
            @Override
            public MfaSettings get() {
                return new MfaSettings(enabled, Set.of(), Set.of(), Set.of(), 14, MfaSettings.BasicAuthPolicy.BLOCK, Set.of(), "",
                        Set.of(), "", "Jira", 5, 15);
            }
        };
        MfaService mfa = new MfaService(null, settings, new JiraEnvironment(), null, null) {
            @Override
            public Map<String, long[]> sessionCutoffs() {
                if (cutoffs == null) {
                    throw new IllegalStateException("the app's services are gone");
                }
                return cutoffs;
            }
        };
        return new UpdateGuard(mfa, events) {
            @Override
            ServletModuleManager servletModules() {
                return servletModules;
            }
        };
    }

    @Test
    void holdsFromTheStartOfTheUpdateUntilTheNewVersionIsEnabled() {
        UpdateGuard g = guard();
        g.onUpgrading(new PluginUpgradingEvent(APP));
        g.onDisabled(new PluginDisabledEvent(APP));
        g.onEnabled(new PluginEnabledEvent(OTHER));
        assertEquals(List.of("register", "addFilterModule"), calls);
        g.onEnabled(new PluginEnabledEvent(APP));
        assertEquals(List.of("register", "addFilterModule", "removeFilterModule", "unregister"), calls);
    }

    @Test
    void theHoldingFilterSitsWhereTheMfaFilterSits() {
        guard().onUpgrading(new PluginUpgradingEvent(APP));
        assertTrue(added.getModule() instanceof HoldingFilter);
        assertEquals(List.of("/*"), added.getPaths());
        assertEquals(FilterLocation.BEFORE_DISPATCH, added.getLocation());
        assertEquals(1, added.getWeight());
        assertEquals(Set.of(DispatcherType.REQUEST, DispatcherType.FORWARD), added.getDispatcherTypes());
    }

    @Test
    void replacingAVersionThatDidNotStartStillKnowsTheVerifiedSessions() {
        UpdateGuard g = guard();
        g.onUpgrading(new PluginUpgradingEvent(APP));
        ServletFilterModuleDescriptor first = added;
        Map<String, long[]> known = cutoffs;
        cutoffs = null;
        g.onUpgrading(new PluginUpgradingEvent(APP));
        assertNotSame(first, added);
        assertSame(known, ((HoldingFilter) added.getModule()).cutoffs);
    }

    @Test
    void withoutAnyKnownChangesNoSessionCountsAsVerified() {
        cutoffs = null;
        guard().onUpgrading(new PluginUpgradingEvent(APP));
        assertNull(((HoldingFilter) added.getModule()).cutoffs);
    }

    @Test
    void disablingTheAppHoldsNobody() {
        UpdateGuard g = guard();
        g.onDisabled(new PluginDisabledEvent(OTHER));
        g.onDisabled(new PluginDisabledEvent(APP));
        assertEquals(List.of("register", "unregister"), calls);
    }

    @Test
    void updatesOfOtherAppsAndASwitchedOffSecondStepHoldNobody() {
        UpdateGuard g = guard();
        g.onUpgrading(new PluginUpgradingEvent(OTHER));
        enabled = false;
        g.onUpgrading(new PluginUpgradingEvent(APP));
        assertEquals(List.of("register"), calls);
    }
}
