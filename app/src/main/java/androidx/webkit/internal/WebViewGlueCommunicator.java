/* Copyright 2018 The Android Open Source Project. Apache-2.0. */
package androidx.webkit.internal;

import android.content.pm.PackageInfo;
import android.os.Build;
import android.os.Looper;
import android.webkit.WebSettings;
import android.webkit.WebView;

import androidx.webkit.ScriptHandler;

import org.chromium.support_lib_boundary.ProxyControllerBoundaryInterface;
import org.chromium.support_lib_boundary.ScriptHandlerBoundaryInterface;
import org.chromium.support_lib_boundary.WebSettingsBoundaryInterface;
import org.chromium.support_lib_boundary.WebViewProviderBoundaryInterface;
import org.chromium.support_lib_boundary.WebViewProviderFactoryBoundaryInterface;
import org.chromium.support_lib_boundary.WebkitToCompatConverterBoundaryInterface;
import org.chromium.support_lib_boundary.util.BoundaryInterfaceReflectionUtil;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;

/** Minimal Chromium boundary used by Median for document-start and renderer darkening. */
public final class WebViewGlueCommunicator {
    private static final String DOCUMENT_START = "DOCUMENT_START_SCRIPT:1";
    private static final String PROXY_OVERRIDE = "PROXY_OVERRIDE:3";
    private static volatile WebViewProviderFactoryBoundaryInterface factory;
    private static volatile String[] features;
    private static volatile String state = "尚未加载";
    private static volatile boolean registrationSucceeded;

    private WebViewGlueCommunicator() {}

    public static boolean isFeatureSupported(String feature) {
        load();
        if (has(feature)) return true;
        return DOCUMENT_START.equals(feature) && has("DOCUMENT_START_SCRIPT");
    }

    /** Reads completed discovery only; never initializes or waits for the provider. */
    public static boolean isFeatureSupportedIfLoaded(String feature) {
        return features != null && has(feature);
    }

    /** A non-blocking optional path for startup connection hints. */
    public static WebViewProviderFactoryBoundaryInterface getFactoryIfLoaded() {
        return features == null ? null : factory;
    }

    /** Returns the provider factory after init; throws when the support boundary is absent. */
    public static WebViewProviderFactoryBoundaryInterface getFactory() {
        load();
        if (factory == null) throw new UnsupportedOperationException(state);
        return factory;
    }

    /** Returns Chromium's process-wide proxy controller boundary. */
    public static ProxyControllerBoundaryInterface getProxyController() {
        return BoundaryInterfaceReflectionUtil.castToSuppLibClass(
                ProxyControllerBoundaryInterface.class, getFactory().getProxyController());
    }

    public static ScriptHandler addDocumentStartJavaScript(
            WebView webView, String script, String[] originRules) {
        if (Looper.myLooper() != Looper.getMainLooper())
            throw new IllegalStateException("document-start requires UI thread");
        load();
        if (factory == null) throw new UnsupportedOperationException(state);
        try {
            WebViewProviderBoundaryInterface provider = BoundaryInterfaceReflectionUtil.castToSuppLibClass(
                    WebViewProviderBoundaryInterface.class, factory.createWebView(webView));
            ScriptHandlerBoundaryInterface handler = provider == null ? null :
                    BoundaryInterfaceReflectionUtil.castToSuppLibClass(
                            ScriptHandlerBoundaryInterface.class,
                            provider.addDocumentStartJavaScript(script, originRules));
            if (handler == null) throw new UnsupportedOperationException("document-start handle unavailable");
            registrationSucceeded = true;
            return new Handler(handler);
        } catch (RuntimeException error) {
            state = error.getClass().getSimpleName();
            throw error;
        } catch (LinkageError error) {
            state = error.getClass().getSimpleName();
            throw new UnsupportedOperationException(state, error);
        }
    }

    public static void setAlgorithmicDarkeningAllowed(WebSettings settings, boolean allowed) {
        load();
        if (factory == null || !has("ALGORITHMIC_DARKENING"))
            throw new UnsupportedOperationException("algorithmic darkening unavailable");
        try {
            WebkitToCompatConverterBoundaryInterface converter =
                    BoundaryInterfaceReflectionUtil.castToSuppLibClass(
                            WebkitToCompatConverterBoundaryInterface.class,
                            factory.getWebkitToCompatConverter());
            WebSettingsBoundaryInterface boundary = converter == null ? null :
                    BoundaryInterfaceReflectionUtil.castToSuppLibClass(
                            WebSettingsBoundaryInterface.class, converter.convertSettings(settings));
            if (boundary == null) throw new UnsupportedOperationException("settings boundary unavailable");
            boundary.setAlgorithmicDarkeningAllowed(allowed);
        } catch (RuntimeException error) {
            state = error.getClass().getSimpleName();
            throw error;
        }
    }

    public static String diagnosticReport() {
        load();
        PackageInfo info = null;
        try { info = WebView.getCurrentWebViewPackage(); } catch (RuntimeException ignored) {}
        String provider = info == null ? "未知" : info.packageName + " " + info.versionName;
        return "System WebView: " + provider
                + "\nGlue: " + (factory == null ? "不可用" : "可用")
                + "\nDocument-start: " + (isFeatureSupported(DOCUMENT_START) ? "支持" : "不支持")
                + "\n代理覆盖: " + (isFeatureSupported(PROXY_OVERRIDE) ? "支持" : "不支持")
                + "\n特性数: " + (features == null ? "未加载（下次查询重试）" : String.valueOf(features.length))
                + "\n注册验证: " + (registrationSucceeded ? "已成功" : "尚未成功")
                + "\n状态: " + state;
    }

    public static void invalidate() {
        synchronized (WebViewGlueCommunicator.class) {
            factory = null;
            features = null;
            state = "尚未加载";
            registrationSucceeded = false;
        }
    }

    /**
     * Loads the optional support boundary after framework provider initialization on a worker.
     * A framework initialization failure must reach the startup failure callback; missing glue
     * can safely leave the caller on the framework's normal synchronous WebView path.
     */
    public static WebViewProviderFactoryBoundaryInterface getFactoryForStartup() {
        if (Build.VERSION.SDK_INT < 28) return null;
        ClassLoader loader = WebView.getWebViewClassLoader();
        load(loader);
        return factory;
    }

    private static boolean has(String feature) {
        String[] values = features;
        if (values == null) return false;
        for (String value : values) {
            if (feature.equals(value) || (("eng".equals(Build.TYPE) || "userdebug".equals(Build.TYPE))
                    && (feature + ":dev").equals(value))) return true;
        }
        return false;
    }

    private static void load() {
        load(null);
    }

    private static void load(ClassLoader startupLoader) {
        if (features != null) return;
        synchronized (WebViewGlueCommunicator.class) {
            if (features != null) return;
            try {
                ClassLoader loader;
                if (startupLoader != null) loader = startupLoader;
                else if (Build.VERSION.SDK_INT >= 28) loader = WebView.getWebViewClassLoader();
                else {
                    Method getFactory = WebView.class.getDeclaredMethod("getFactory");
                    getFactory.setAccessible(true);
                    Object provider = getFactory.invoke(null);
                    loader = provider == null ? null : provider.getClass().getClassLoader();
                }
                Class<?> glue = Class.forName(
                        "org.chromium.support_lib_glue.SupportLibReflectionUtil", false, loader);
                InvocationHandler handler = (InvocationHandler) glue
                        .getDeclaredMethod("createWebViewProviderFactory").invoke(null);
                WebViewProviderFactoryBoundaryInterface loaded =
                        BoundaryInterfaceReflectionUtil.castToSuppLibClass(
                                WebViewProviderFactoryBoundaryInterface.class, handler);
                String[] advertised = loaded == null ? null : loaded.getSupportedFeatures();
                if (advertised == null) advertised = new String[0];
                // Publish factory and features together after discovery succeeds. A concurrent
                // feature query must not observe a half-initialized factory as unsupported.
                factory = loaded;
                state = loaded == null ? "factory unavailable" : "ok";
                features = advertised;
            } catch (ClassNotFoundException error) {
                // Upstream parity: a missing glue entry point means this provider ships no
                // support-library features. Publish an empty table permanently.
                state = error.getClass().getSimpleName();
                features = new String[0];
            } catch (Exception error) {
                // Transient or unexpected failure (provider init, reflection): keep features
                // unpublished so the next query retries instead of caching a bogus result.
                state = error.getClass().getSimpleName();
            } catch (LinkageError error) {
                state = error.getClass().getSimpleName();
            }
        }
    }

    private static final class Handler implements ScriptHandler {
        private ScriptHandlerBoundaryInterface value;
        Handler(ScriptHandlerBoundaryInterface value) { this.value = value; }
        @Override public synchronized void remove() {
            ScriptHandlerBoundaryInterface current = value;
            value = null;
            if (current != null) try { current.remove(); } catch (RuntimeException ignored) {}
        }
    }
}
