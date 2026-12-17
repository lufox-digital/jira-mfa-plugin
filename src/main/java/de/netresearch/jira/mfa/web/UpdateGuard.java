package de.netresearch.jira.mfa.web;

import com.atlassian.jira.component.ComponentAccessor;
import com.atlassian.jira.security.groups.GroupManager;
import com.atlassian.plugin.ModuleDescriptor;
import com.atlassian.plugin.PluginPermission;
import com.atlassian.plugin.event.PluginEventListener;
import com.atlassian.plugin.event.PluginEventManager;
import com.atlassian.plugin.event.events.PluginEnabledEvent;
import com.atlassian.plugin.event.events.PluginUpgradingEvent;
import com.atlassian.plugin.impl.StaticPlugin;
import com.atlassian.plugin.module.ModuleFactory;
import com.atlassian.plugin.servlet.ServletModuleManager;
import com.atlassian.plugin.servlet.descriptors.ServletFilterModuleDescriptor;
import de.netresearch.jira.mfa.core.EnforcementPolicy;
import de.netresearch.jira.mfa.core.MfaSettings;
import de.netresearch.jira.mfa.core.RequestClassifier;
import de.netresearch.jira.mfa.core.VerifiedMark;
import de.netresearch.jira.mfa.service.MfaService;
import org.dom4j.DocumentHelper;
import org.dom4j.Element;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.inject.Inject;
import javax.inject.Named;
import javax.servlet.Filter;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;

/**
 * Keeps the second step enforced while the app is updated. Jira disables the
 * running version, and with it {@link MfaFilter}, seconds before the new
 * version's filter is in place; without a stand-in every session that has
 * passed only the password would be served in between.
 *
 * <p>The outgoing version therefore registers a {@link HoldingFilter} with
 * Jira's servlet module manager directly, not as a module of the app, so it
 * outlives the app's deactivation. It goes when the new version is enabled, and
 * stops holding after {@link #HOLD_MILLIS} if that never happens, also when an
 * administrator disables or uninstalls the app after the failed update. Without
 * an update before it, disabling or uninstalling is not held up.
 */
@Named
public class UpdateGuard implements AutoCloseable {
    private static final Logger LOG = LoggerFactory.getLogger(UpdateGuard.class);
    /** An update left the app without its filter for up to 4.5 seconds on a test instance; a failed one must not lock people out for long. */
    static final long HOLD_MILLIS = 120_000L;
    /** Loads what the holding filter needs now: the app's class loader may be closed once the old version is uninstalled. */
    private static final List<Class<?>> NEEDED = List.of(RequestClassifier.class, RequestClassifier.AuthScheme.class,
            VerifiedMark.class, MfaFilter.class, MfaServletSupport.class, EnforcementPolicy.class, GroupManager.class);

    private final MfaService mfa;
    private final PluginEventManager events;
    private volatile ServletFilterModuleDescriptor holding;
    private volatile Map<String, long[]> knownCutoffs;

    @Inject
    public UpdateGuard(MfaService mfa) {
        // Not an imported service: its proxy dies with the app, and the guard could not unregister afterwards.
        this(mfa, ComponentAccessor.getComponent(PluginEventManager.class));
    }

    UpdateGuard(MfaService mfa, PluginEventManager events) {
        this.mfa = mfa;
        this.events = events;
        events.register(this);
    }

    ServletModuleManager servletModules() {
        return ComponentAccessor.getComponent(ServletModuleManager.class);
    }

    @PluginEventListener
    public void onUpgrading(PluginUpgradingEvent event) {
        if (!isThisApp(event.getPlugin().getKey())) {
            return;
        }
        try {
            MfaSettings settings = mfa.settings();
            if (!settings.enabled) {
                return;
            }
            Filter filter = new HoldingFilter(mfa.env(), settings, cutoffs(), TimeUnit.MILLISECONDS.toNanos(HOLD_MILLIS),
                    System::nanoTime, LOG);
            ServletFilterModuleDescriptor descriptor = descriptor(filter, servletModules());
            servletModules().addFilterModule(descriptor);
            holding = descriptor;
            LOG.info("The app is being updated; sessions without a second step are held until the new version runs");
        } catch (RuntimeException e) {
            LOG.error("The second step is not enforced while the app is updated", e);
        }
    }

    @PluginEventListener
    public void onEnabled(PluginEnabledEvent event) {
        if (holding != null && isThisApp(event.getPlugin().getKey())) {
            servletModules().removeFilterModule(holding);
            events.unregister(this);
        }
    }

    /**
     * Called by Spring when it destroys the bean: the app is disabled, or its
     * start failed after the bean was created. During an update the guard
     * stays registered until the new version is enabled.
     */
    @Override
    public void close() {
        if (holding == null) {
            events.unregister(this);
        }
    }

    private static boolean isThisApp(String pluginKey) {
        return MfaServletSupport.PLUGIN_KEY.equals(pluginKey);
    }

    private Map<String, long[]> cutoffs() {
        try {
            knownCutoffs = mfa.sessionCutoffs();
        } catch (RuntimeException e) {
            // Expected when this update replaces a version that did not start: this version's services are gone,
            // and no factor can have changed since.
            LOG.warn("Cannot read when factors changed; {}", knownCutoffs == null
                    ? "verified sessions are held during the update, too" : "using what was read before the failed update", e);
        }
        return knownCutoffs;
    }

    static ServletFilterModuleDescriptor descriptor(Filter filter, ServletModuleManager servletModules) {
        // same place in the chain as mfa-filter in atlassian-plugin.xml
        Element e = DocumentHelper.createElement("servlet-filter").addAttribute("key", "mfa-update-guard")
                .addAttribute("class", HoldingFilter.class.getName())
                .addAttribute("location", "before-dispatch").addAttribute("weight", "1");
        e.addElement("url-pattern").setText("/*");
        e.addElement("dispatcher").setText("REQUEST");
        e.addElement("dispatcher").setText("FORWARD");
        StaticPlugin owner = new StaticPlugin();
        owner.setKey(MfaServletSupport.PLUGIN_KEY + ".update");
        owner.getPluginInformation().setPermissions(Set.of(PluginPermission.EXECUTE_JAVA));
        ServletFilterModuleDescriptor d = new ServletFilterModuleDescriptor(new ModuleFactory() {
            @Override
            public <T> T createModule(String name, ModuleDescriptor<T> moduleDescriptor) {
                @SuppressWarnings("unchecked")
                T module = (T) filter;
                return module;
            }
        }, servletModules);
        d.init(owner, e);
        return d;
    }
}
