package com.ali.icyng

import java.net.URI

/**
 * icyng://install?url=<https-url> deeplink validation (pure).
 * Only an https URL with a host and no embedded credentials is
 * accepted; it is forwarded to MainActivity as an extra for the
 * normal import preview/confirm flow, never auto-imported here.
 */
object InstallLinkLogic {
    const val SCHEME: String = "icyng"
    const val HOST: String = "install"
    const val SCHEME_V2RAYNG: String = "v2rayng"
    const val HOST_INSTALL_SUB: String = "install-sub"
    const val HOST_INSTALL_CONFIG: String = "install-config"
    const val PARAM_URL: String = "url"
    /** Intent extra MainActivity reads (integrator hook). */
    const val EXTRA_INSTALL_URL: String = "installUrl"
    private const val MAX_URL_CHARS: Int = 4096

    /** Validate the deeplink parts; returns the https URL to
     *  forward, or null when the link must be ignored. */
    fun validate(
        scheme: String?,
        host: String?,
        urlParam: String?,
    ): String? {
        val icyngLink = SCHEME.equals(scheme, ignoreCase = true)
            && HOST.equals(host, ignoreCase = true)
        val v2rayngLink = SCHEME_V2RAYNG.equals(scheme,
                ignoreCase = true)
            && (HOST_INSTALL_SUB.equals(host, ignoreCase = true)
                || HOST_INSTALL_CONFIG.equals(host,
                    ignoreCase = true))
        if (!icyngLink && !v2rayngLink) return null
        return validateInstallUrl(urlParam)
    }

    fun validateInstallUrl(urlParam: String?): String? {
        val text = urlParam?.trim().orEmpty()
        if (text.isEmpty() || text.length > MAX_URL_CHARS) return null
        if (text.any { it <= ' ' || it == '\\' || it == '"' }) {
            return null
        }
        val uri = try {
            URI(text)
        } catch (e: Exception) {
            return null
        }
        if (!"https".equals(uri.scheme, ignoreCase = true)) {
            return null
        }
        if (uri.host.isNullOrEmpty()) return null
        if (uri.userInfo != null) return null
        return text
    }
}
