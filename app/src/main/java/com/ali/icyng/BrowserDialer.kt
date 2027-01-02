package com.ali.icyng

import android.content.Context
import android.os.Handler
import android.os.Looper
import android.webkit.CookieManager
import android.webkit.WebSettings
import android.webkit.WebStorage
import android.webkit.WebResourceError
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * Browser Dialer engine (vc32800, clean-room).
 *
 * The core's browser-dialer hook (Libv2ray.reconcileBrowserDialer)
 * serves a dialer page on a loopback port; a real browser engine
 * must load http://127.0.0.1:<port>/ and keep it alive so the
 * core can dial WS/XHTTP through the browser's network stack.
 *
 * Both profile values "OkHttp" and "WebView" use this WebView
 * engine: the tree ships no OkHttp dependency, and adding one
 * solely for the dialer page is not justified -- the page is a
 * JS dialer, which an HTTP client cannot execute anyway. The
 * distinction is therefore accepted at the profile gate and
 * served by the same engine; this is documented, not silent.
 *
 * All WebView work happens on the main thread. start() blocks
 * the calling (service worker) thread briefly for a real
 * success/failure answer; stop() is fire-and-forget on main.
 *
 * Reaudit 23: navigation is allowlisted to the dialer origin
 * itself (http://127.0.0.1:<port>, plus about:blank for
 * teardown) -- the page may open WS/XHTTP subresources to
 * the real server, which is its job, but it can never
 * navigate the hidden WebView to another origin/scheme.
 * Renderer death (and main-frame failure after a successful
 * load) is reported through [onFailure] as well as
 * lastError/activePort, so the service watchdog/reconnect
 * path hears about it instead of a silent dead dialer.
 */
object BrowserDialer {
    private val mainHandler = Handler(Looper.getMainLooper())
    private var webView: WebView? = null
    private var keepalive: Runnable? = null
    // Finding 28: start/stop generation. A start runnable
    // posted to main that runs after its latch timed out (or
    // after stop) must not create a leaked hidden WebView.
    private val generation =
        java.util.concurrent.atomic.AtomicInteger(0)

    @Volatile var activePort: Int = 0
        private set
    @Volatile var lastError: String = ""
        private set
    @Volatile var lastBlockedNavigation: String = ""
        private set

    /** Reaudit 23: invoked (main thread) with a named reason
     *  when the renderer dies or the established dialer page
     *  fails; the service sets this to trigger its
     *  watchdog/reconnect instead of polling a dead dialer. */
    @Volatile var onFailure: ((String) -> Unit)? = null
    // Generation whose load finished; failures after this are
    // reported via onFailure (initial-load failure is already
    // reported synchronously by start() returning false).
    @Volatile private var establishedGen: Int = -1
    private val failureNotifiedGen =
        java.util.concurrent.atomic.AtomicInteger(-1)

    /** True only for the dialer origin itself (any path) or
     *  about:blank teardown. Pure; no DNS, no userinfo. */
    fun isAllowedNavigation(url: String?, port: Int): Boolean {
        val u = (url ?: "").trim()
        if (u == "about:blank") return true
        if (port !in 1..65535) return false
        val uri = try {
            java.net.URI(u)
        } catch (ignored: Throwable) {
            return false
        }
        return uri.scheme == "http" &&
            uri.host == "127.0.0.1" &&
            uri.port == port &&
            uri.userInfo == null
    }

    private fun notifyFailure(gen: Int, reason: String) {
        if (generation.get() != gen) return
        lastError = reason
        activePort = 0
        if (failureNotifiedGen.getAndSet(gen) != gen) {
            try { onFailure?.invoke(reason) }
            catch (ignored: Throwable) {}
        }
    }

    fun isActive(): Boolean = activePort > 0

    /**
     * Create the hidden WebView and load the dialer page.
     * Returns true only when the WebView was really created
     * and the load was issued on the main thread.
     */
    fun start(context: Context, port: Int): Boolean {
        if (port < 1 || port > 65535) return false
        val appCtx = context.applicationContext
        if (Looper.myLooper() == Looper.getMainLooper()) {
            return startOnMain(appCtx, port,
                generation.incrementAndGet())
        }
        val gen = generation.incrementAndGet()
        val latch = CountDownLatch(1)
        var ok = false
        mainHandler.post {
            // A start that timed out / was superseded must not
            // create a WebView later (finding 7/28 race).
            if (generation.get() != gen) { latch.countDown(); return@post }
            try {
                ok = generation.get() == gen &&
                    startOnMain(appCtx, port, gen, latch)
                if (!ok) latch.countDown()
            } catch (ignored: Throwable) {
                ok = false
                latch.countDown()
            }
        }
        val done = try {
            // True only after onPageFinished with no main-frame
            // error: a cleartext-blocked page fails explicitly.
            latch.await(10, TimeUnit.SECONDS) && ok &&
                lastError.isEmpty()
        } catch (ie: InterruptedException) {
            Thread.currentThread().interrupt()
            generation.incrementAndGet()
            stop()
            false
        }
        if (!done) {
            // Invalidate the posted runnable and tear down
            // anything it may still create.
            generation.incrementAndGet()
            stop()
        }
        return done
    }

    private fun startOnMain(context: Context, port: Int,
            gen: Int, latch: CountDownLatch? = null): Boolean {
        stopOnMain()
        if (generation.get() != gen) return false
        lastError = ""
        return try {
            val wv = WebView(context)
            val s: WebSettings = wv.settings
            s.javaScriptEnabled = true
            // No persistent origin storage for a loopback
            // dialer page (finding 28).
            s.domStorageEnabled = false
            s.databaseEnabled = false
            s.mediaPlaybackRequiresUserGesture = false
            s.cacheMode = WebSettings.LOAD_DEFAULT
            s.loadsImagesAutomatically = false
            // Reaudit 23 hardening: loopback page needs no
            // file/content access and no popup windows.
            s.allowFileAccess = false
            s.allowContentAccess = false
            s.javaScriptCanOpenWindowsAutomatically = false
            s.setSupportMultipleWindows(false)
            wv.webViewClient = object : WebViewClient() {
                // Reaudit 23: navigation allowlist -- only the
                // dialer origin may ever load in this WebView.
                override fun shouldOverrideUrlLoading(
                        view: WebView?,
                        request: WebResourceRequest?): Boolean {
                    val url = request?.url?.toString()
                    if (isAllowedNavigation(url, port)) return false
                    if (generation.get() == gen) {
                        // Recorded, not fatal: blocking the
                        // navigation is the handling, and
                        // lastError must stay clean or start()
                        // would hang to its latch timeout.
                        lastBlockedNavigation =
                            "browser-dialer-navigation-blocked"
                    }
                    return true
                }
                @Deprecated("legacy overload")
                override fun shouldOverrideUrlLoading(
                        view: WebView?, url: String?): Boolean {
                    if (isAllowedNavigation(url, port)) return false
                    if (generation.get() == gen) {
                        // Recorded, not fatal: blocking the
                        // navigation is the handling, and
                        // lastError must stay clean or start()
                        // would hang to its latch timeout.
                        lastBlockedNavigation =
                            "browser-dialer-navigation-blocked"
                    }
                    return true
                }
                override fun onPageFinished(view: WebView?, url: String?) {
                    if (generation.get() == gen &&
                        lastError.isEmpty()) {
                        establishedGen = gen
                        latch?.countDown()
                    }
                }
                override fun onReceivedError(view: WebView?,
                        request: WebResourceRequest?,
                        error: WebResourceError?) {
                    if (generation.get() == gen &&
                        request?.isForMainFrame == true) {
                        val wasEstablished =
                            establishedGen == gen
                        lastError = "browser-dialer-load-failed"
                        activePort = 0
                        latch?.countDown()
                        // Established dialer died: report for
                        // reconnect (reaudit 23). Initial-load
                        // failure already fails start().
                        if (wasEstablished) {
                            notifyFailure(gen,
                                "browser-dialer-load-failed")
                        }
                    }
                }
                override fun onRenderProcessGone(view: WebView?,
                        detail: android.webkit.RenderProcessGoneDetail?): Boolean {
                    if (generation.get() != gen) return true
                    // Reaudit 23: report renderer death via the
                    // callback (watchdog/reconnect), not only
                    // lastError; teardown so no dead WebView or
                    // keepalive survives.
                    notifyFailure(gen,
                        "browser-dialer-renderer-gone")
                    latch?.countDown()
                    stopOnMain()
                    return true
                }
            }
            webView = wv
            activePort = port
            wv.loadUrl("http://127.0.0.1:" + port + "/")
            wv.onResume()
            wv.resumeTimers()
            // Keepalive: a hidden WebView's timers/JS can be
            // throttled; resume them periodically so the dialer
            // page stays able to open WS/XHTTP connections.
            val ka = object : Runnable {
                override fun run() {
                    if (generation.get() != gen) return
                    val cur = webView ?: return
                    if (cur !== wv) return
                    try {
                        cur.onResume()
                        cur.resumeTimers()
                    } catch (ignored: Throwable) {
                    }
                    mainHandler.postDelayed(this, 30000)
                }
            }
            keepalive = ka
            mainHandler.postDelayed(ka, 30000)
            // When called on the main thread directly there is
            // no latch to wait on; load errors still clear
            // activePort via the client above.
            if (latch == null) true else true
        } catch (t: Throwable) {
            stopOnMain()
            false
        }
    }

    /** Pause + clear + destroy on the main thread; safe to
     *  call twice, and unconditional: callers must stop even
     *  when their active flag is already false (finding 28). */
    fun stop() {
        generation.incrementAndGet()
        if (Looper.myLooper() == Looper.getMainLooper()) {
            stopOnMain()
        } else {
            mainHandler.post { stopOnMain() }
        }
    }

    private fun stopOnMain() {
        keepalive?.let { mainHandler.removeCallbacks(it) }
        keepalive = null
        val wv = webView
        webView = null
        activePort = 0
        if (wv != null) {
            try { wv.stopLoading() } catch (ignored: Throwable) {}
            try { wv.onPause() } catch (ignored: Throwable) {}
            // Finding 28: really clear, as claimed -- cache,
            // history, form data, DOM storage, databases and
            // cookies of the dialer origin must not persist.
            try { wv.clearCache(true) } catch (ignored: Throwable) {}
            try { wv.clearHistory() } catch (ignored: Throwable) {}
            try { wv.clearFormData() } catch (ignored: Throwable) {}
            try { wv.clearSslPreferences() }
            catch (ignored: Throwable) {}
            try { WebStorage.getInstance().deleteAllData() }
            catch (ignored: Throwable) {}
            try {
                CookieManager.getInstance()
                    .removeAllCookies(null)
                CookieManager.getInstance().flush()
            } catch (ignored: Throwable) {}
            try { wv.loadUrl("about:blank") } catch (ignored: Throwable) {}
            try { wv.destroy() } catch (ignored: Throwable) {}
        }
    }
}
