package com.ali.icyng

import android.app.Activity
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.RadioButton
import android.widget.RadioGroup
import android.widget.TextView
import android.widget.ScrollView
import android.widget.Toast
import java.net.URI

/**
 * Tasker / Locale plugin + install deeplink (clean-room, original
 * implementation of the public Locale plugin protocol).
 *
 * Protocol surface:
 *  - Config activity: com.twofortyfouram.locale.intent.action
 *    .EDIT_SETTING, returns RESULT_OK with the setting Bundle in
 *    com.twofortyfouram.locale.intent.extra.BUNDLE and a human
 *    summary in ...extra.STRING_BLURB.
 *  - Fire receiver: com.twofortyfouram.locale.intent.action
 *    .FIRE_SETTING with the same Bundle extra.
 *
 * The Bundle only ever carries an action verb and, optionally, a
 * profile name or id. Profile links/secrets are never put into
 * intents or bundles; the receiver resolves name/id against the
 * encrypted Store locally and starts IcyVpnService by profileId
 * only (the service re-reads the profile from Store).
 *
 * [TaskerPluginLogic] and [InstallLinkLogic] are pure (Map/String
 * in, value out, no Android types) so they can be unit-tested
 * off-device once split into their own file; the Android glue
 * below only converts Bundle/Uri <-> Map/String.
 */
object TaskerPluginLogic {
    const val KEY_ACTION: String = "com.ali.icyng.tasker.ACTION"
    const val KEY_PROFILE_ID: String = "com.ali.icyng.tasker.PROFILE_ID"
    const val KEY_PROFILE_NAME: String =
        "com.ali.icyng.tasker.PROFILE_NAME"
    const val KEY_VERSION: String = "com.ali.icyng.tasker.VERSION"
    const val VERSION: Int = 1

    const val ACTION_START: String = "start"
    const val ACTION_STOP: String = "stop"
    const val ACTION_TOGGLE: String = "toggle"
    const val ACTION_SELECT: String = "select"

    private const val MAX_PROFILE_REF_CHARS: Int = 256

    /** A validated plugin command. Holds no secrets: [profileId]
     *  and [profileName] are lookup keys only. */
    class Command(
        val action: String,
        val profileId: String?,
        val profileName: String?,
    ) {
        override fun toString(): String =
            "TaskerCommand(action=$action, " +
                "profileId=${if (profileId == null) "null" else "***"}, " +
                "profileName=${profileName ?: "null"})"
    }

    /**
     * Validate a caller-supplied bundle (as a plain map). Returns
     * null for anything malformed; unknown keys are ignored
     * (plugin hosts may add their own), but known keys must have
     * exactly the expected types and shapes:
     *  - action: one of start/stop/toggle/select (required)
     *  - select: exactly one of profile id / profile name
     *  - start: at most one of profile id / profile name
     *  - stop/toggle: no profile reference
     *  - a profile reference is a short label/id, never a link:
     *    anything containing "://" or control chars is rejected,
     *    so a config link can never be smuggled through here.
     */
    fun validate(values: Map<String, Any?>?): Command? {
        if (values == null) return null
        val version = values[KEY_VERSION]
        if (version != null) {
            val ok = (version is Number && version.toInt() == VERSION) ||
                (version is String && version == VERSION.toString())
            if (!ok) return null
        }
        val action = values[KEY_ACTION] as? String ?: return null
        if (action != ACTION_START && action != ACTION_STOP &&
            action != ACTION_TOGGLE && action != ACTION_SELECT) {
            return null
        }
        val id = profileRef(values[KEY_PROFILE_ID], isId = true)
        if (values.containsKey(KEY_PROFILE_ID) && id == null) {
            return null
        }
        val name = profileRef(values[KEY_PROFILE_NAME], isId = false)
        if (values.containsKey(KEY_PROFILE_NAME) && name == null) {
            return null
        }
        when (action) {
            ACTION_SELECT ->
                if ((id == null) == (name == null)) return null
            ACTION_START ->
                if (id != null && name != null) return null
            else ->
                if (id != null || name != null) return null
        }
        return Command(action, id, name)
    }

    private fun profileRef(value: Any?, isId: Boolean): String? {
        if (value == null) return null
        val text = (value as? String)?.trim() ?: return null
        if (text.isEmpty() || text.length > MAX_PROFILE_REF_CHARS) {
            return null
        }
        if (text.contains("://")) return null
        if (text.any { it < ' ' }) return null
        if (isId && text.any { it.isWhitespace() }) return null
        return text
    }

    /** Bundle-ready map for a validated command. */
    fun toMap(command: Command): Map<String, Any> {
        val out = LinkedHashMap<String, Any>()
        out[KEY_VERSION] = VERSION
        out[KEY_ACTION] = command.action
        if (command.profileId != null) {
            out[KEY_PROFILE_ID] = command.profileId
        }
        if (command.profileName != null) {
            out[KEY_PROFILE_NAME] = command.profileName
        }
        return out
    }

    /** Per-config tokens (reaudit 39): each saved config adds
     *  its own token; saving a second task never resets the
     *  first. Stored newline-joined in one encrypted secret,
     *  capped so the set cannot grow without bound. */
    const val MAX_TOKENS: Int = 16
    fun parseTokens(stored: String?): List<String> =
        (stored ?: "").split('\n').map { it.trim() }
            .filter { it.length >= 8 }.distinct()
    /** New stored set with [token] added, or null when the cap
     *  is reached and [token] is not already present. */
    fun addToken(stored: String?, token: String?): String? {
        val t = (token ?: "").trim()
        if (t.length < 8 || t.any { it.isWhitespace() }) return null
        val cur = parseTokens(stored)
        if (cur.contains(t)) return cur.joinToString("\n")
        if (cur.size >= MAX_TOKENS) return null
        return (cur + t).joinToString("\n")
    }
    /** Constant-time membership: every stored token is
     *  compared, no early exit on a match position. */
    fun tokenAccepted(stored: String?, given: String?): Boolean {
        if (given.isNullOrEmpty()) return false
        var ok = false
        for (t in parseTokens(stored)) {
            if (java.security.MessageDigest.isEqual(
                    t.toByteArray(Charsets.UTF_8),
                    given.toByteArray(Charsets.UTF_8))) ok = true
        }
        return ok
    }

    /** Human summary for the plugin host's UI (STRING_BLURB).
     *  Shows the profile name the user picked, never a raw id
     *  and never any link/secret. */
    fun summary(command: Command): String {
        val base = when (command.action) {
            ACTION_START -> "IcyNG: start VPN"
            ACTION_STOP -> "IcyNG: stop VPN"
            ACTION_TOGGLE -> "IcyNG: toggle VPN"
            ACTION_SELECT -> "IcyNG: select profile"
            else -> "IcyNG"
        }
        val name = command.profileName
        return if (name.isNullOrEmpty()) base else "$base ($name)"
    }
}

/**
 * Binds WebDav's persistence seam to the encrypted Store:
 * secrets go through Store.getSecretStr/setSecretStr
 * (Keystore-encrypted, fail-closed, plaintext key removed),
 * the cleartext opt-in through the plain bool setting.
 */
class StoreSecretSettings(private val store: Store) :
    WebDav.SecretSettings {
    override fun getSecret(key: String): String? =
        store.getSecretStr(key)

    override fun setSecret(key: String, value: String): Boolean =
        store.setSecretStr(key, value)

    override fun getBool(key: String, def: Boolean): Boolean =
        store.getBool(key, def)

    override fun setBool(key: String, value: Boolean) {
        store.setBool(key, value)
    }
}

/**
 * FIRE_SETTING receiver. Exported (the plugin host is another
 * app), so every bundle is treated as untrusted input and run
 * through [TaskerPluginLogic.validate]; the worst a forged
 * bundle can do is start/stop/toggle the VPN or select an
 * existing profile by name/id. No link or secret is accepted.
 */
class TaskerPluginReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context?, intent: Intent?) {
        if (context == null || intent == null) return
        if (intent.action != ACTION_FIRE_SETTING) return
        val bundle = try {
            @Suppress("DEPRECATION")
            intent.getBundleExtra(EXTRA_BUNDLE)
        } catch (e: Exception) {
            null
        } ?: return
        val values = bundleToMap(bundle)
        // Authenticated gate (vc32800): the user must enable a
        // token in the plugin config; it is stored encrypted
        // and compared constant-time. No stored token (feature
        // off) or a missing/wrong token = reject, fail-closed.
        // A signature permission cannot be used here because
        // the plugin host is a different app/signature.
        val storedTokens = try {
            val store = Store(context)
            listOfNotNull(store.getSecretStr("taskerTokens"),
                store.getSecretStr("taskerToken"))
                .joinToString("\n")
        } catch (e: Exception) { null }
        val givenToken = values["token"] as? String
        if (!TaskerPluginLogic.tokenAccepted(
                storedTokens, givenToken)) return
        val command = TaskerPluginLogic.validate(values)
            ?: return
        // Opt-in gate: exported receiver does nothing until the
        // user enables the plugin (settings toggle or saving a
        // Tasker config). Forged bundles from other apps are inert
        // while disabled.
        if (!Store(context).getBool("taskerEnabled", false)) return
        val appContext = context.applicationContext
        val pending = goAsync()
        Thread {
            try {
                execute(appContext, command)
            } catch (ignored: Throwable) {
                // Plugin fire must never crash the host process;
                // failures leave the VPN state untouched.
            } finally {
                try {
                    pending?.finish()
                } catch (ignored: Throwable) {
                }
            }
        }.start()
    }

    private fun execute(context: Context, command: TaskerPluginLogic.Command) {
        when (command.action) {
            TaskerPluginLogic.ACTION_STOP -> {
                startService(
                    context,
                    Intent(context, IcyVpnService::class.java)
                        .setAction(IcyVpnService.ACTION_STOP))
            }
            TaskerPluginLogic.ACTION_SELECT -> {
                val id = resolveProfileId(context, command) ?: return
                Store(context).setSelectedId(id)
                // Selection only: a running session is not
                // restarted implicitly.
            }
            TaskerPluginLogic.ACTION_TOGGLE -> {
                if (IcyVpnService.running ||
                    IcyVpnService.statusCode ==
                    IcyVpnService.ST_CONNECTING) {
                    startService(
                        context,
                        Intent(context, IcyVpnService::class.java)
                            .setAction(IcyVpnService.ACTION_STOP))
                } else {
                    startVpn(context, null)
                }
            }
            TaskerPluginLogic.ACTION_START -> {
                var profileId: String? = null
                if (command.profileId != null ||
                    command.profileName != null) {
                    profileId = resolveProfileId(context, command)
                        ?: return
                    Store(context).setSelectedId(profileId)
                }
                startVpn(context, profileId)
            }
        }
    }

    /** Resolve a name/id reference to an existing profile id.
     *  Ambiguous names (more than one exact match) resolve to
     *  null: never guess which server the user meant. */
    private fun resolveProfileId(
        context: Context,
        command: TaskerPluginLogic.Command,
    ): String? {
        val profiles = Store(context).loadProfiles() ?: return null
        val wantedId = command.profileId
        val wantedName = command.profileName
        var found: String? = null
        for (profile in profiles) {
            if (profile == null) continue
            val matches = when {
                wantedId != null -> wantedId == profile.id
                wantedName != null -> wantedName == profile.name?.trim()
                else -> false
            }
            if (matches) {
                if (found != null) return null
                found = profile.id
            }
        }
        return found
    }

    private fun startVpn(context: Context, profileId: String?) {
        if (Health.vpnConsentRequired(try {
                context.getSharedPreferences("icyng",
                    Context.MODE_PRIVATE)
                    .getBoolean("proxyOnly", false)
            } catch (ignored: Throwable) { false })
            && VpnService.prepare(context) != null) {
            // VPN consent missing: open the app with the same
            // one-time-nonce auto-connect handshake the tile and
            // widget use, so a bare extra from another app can
            // never trigger a connect by itself.
            val nonce = java.util.UUID.randomUUID().toString()
            context.getSharedPreferences("icyng", Context.MODE_PRIVATE)
                .edit().putString("autoConnectNonce", nonce)
                .putLong(
                    "autoConnectNonceAtMs",
                    System.currentTimeMillis())
                .commit()
            val open = Intent(context, MainActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                .putExtra("autoConnect", true)
                .putExtra("autoConnectNonce", nonce)
            try {
                context.startActivity(open)
            } catch (ignored: Throwable) {
            }
            return
        }
        val intent = Intent(context, IcyVpnService::class.java)
            .setAction(IcyVpnService.ACTION_START)
        if (!profileId.isNullOrEmpty()) {
            // Id only, never the profile link: the service
            // re-reads the profile from the encrypted Store.
            intent.putExtra("profileId", profileId)
        }
        startService(context, intent)
    }

    private fun startService(context: Context, intent: Intent) {
        try {
            if (Build.VERSION.SDK_INT >= 26) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        } catch (ignored: Throwable) {
            // Background FGS restrictions can refuse the start;
            // the plugin fire then simply has no effect.
        }
    }

    companion object {
        const val ACTION_FIRE_SETTING: String =
            "com.twofortyfouram.locale.intent.action.FIRE_SETTING"
        const val EXTRA_BUNDLE: String =
            "com.twofortyfouram.locale.intent.extra.BUNDLE"

        internal fun bundleToMap(bundle: Bundle): Map<String, Any?> {
            val out = LinkedHashMap<String, Any?>()
            for (key in bundle.keySet()) {
                out[key] = try {
                    @Suppress("DEPRECATION")
                    bundle.get(key)
                } catch (e: Exception) {
                    null
                }
            }
            return out
        }

        internal fun mapToBundle(values: Map<String, Any>): Bundle {
            val bundle = Bundle()
            for ((key, value) in values) {
                when (value) {
                    is String -> bundle.putString(key, value)
                    is Int -> bundle.putInt(key, value)
                    else -> Unit
                }
            }
            return bundle
        }
    }
}

/**
 * EDIT_SETTING config activity: minimal original UI (action
 * radio group + optional profile name/id fields). Returns only
 * the validated action bundle; profile secrets are never shown
 * or returned.
 */
class TaskerPluginConfigActivity : Activity() {
    private lateinit var actionGroup: RadioGroup
    private lateinit var nameField: EditText
    private lateinit var idField: EditText
    private lateinit var tokenField: EditText
    private val radioIds = LinkedHashMap<Int, String>()

    override fun attachBaseContext(base: Context?) {
        super.attachBaseContext(L10n.wrap(base))
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val root = LinearLayout(this)
        root.orientation = LinearLayout.VERTICAL
        val pad = (16 * resources.displayMetrics.density).toInt()
        root.setPadding(pad, pad, pad, pad)

        val title = TextView(this)
        title.text = getString(R.string.tasker_plugin_name)
        title.textSize = 18f
        root.addView(title)

        // Reaudit 39: show who is asking and what saving
        // grants, so a deceptive app cannot silently collect
        // a token. The caller is the calling package/referrer
        // the system reports; unknown stays explicit.
        val caller = try {
            callingPackage ?: referrer?.host
        } catch (ignored: Throwable) { null }
        val callerView = TextView(this)
        callerView.text = if (caller.isNullOrBlank())
            getString(R.string.tasker_caller_unknown)
        else getString(R.string.tasker_caller, caller)
        root.addView(callerView)
        val warnView = TextView(this)
        warnView.text = getString(R.string.tasker_token_warning)
        root.addView(warnView)

        actionGroup = RadioGroup(this)
        addActionRadio(
            R.string.tasker_action_start,
            TaskerPluginLogic.ACTION_START)
        addActionRadio(
            R.string.tasker_action_stop,
            TaskerPluginLogic.ACTION_STOP)
        addActionRadio(
            R.string.tasker_action_toggle,
            TaskerPluginLogic.ACTION_TOGGLE)
        addActionRadio(
            R.string.tasker_action_select,
            TaskerPluginLogic.ACTION_SELECT)
        root.addView(actionGroup)

        nameField = EditText(this)
        nameField.hint = getString(R.string.tasker_profile_name_hint)
        nameField.setSingleLine(true)
        root.addView(nameField)

        idField = EditText(this)
        idField.hint = getString(R.string.tasker_profile_id_hint)
        idField.setSingleLine(true)
        root.addView(idField)

        tokenField = EditText(this)
        tokenField.hint = getString(R.string.tasker_token_hint)
        tokenField.setSingleLine(true)
        tokenField.inputType =
            android.text.InputType.TYPE_CLASS_TEXT or
                android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD
        root.addView(tokenField)

        val buttons = LinearLayout(this)
        buttons.orientation = LinearLayout.HORIZONTAL
        val cancel = Button(this)
        cancel.text = getString(R.string.cancel)
        cancel.setOnClickListener {
            setResult(RESULT_CANCELED)
            finish()
        }
        buttons.addView(cancel)
        val save = Button(this)
        save.text = getString(R.string.save)
        save.setOnClickListener { saveAndFinish() }
        buttons.addView(save)
        root.addView(buttons)

        // Reaudit 74: scrollable + window insets, so small
        // screens / large fonts / edge-to-edge never clip
        // the Save button.
        val scroll = ScrollView(this)
        scroll.addView(root)
        scroll.setOnApplyWindowInsetsListener { v, insets ->
            v.setPadding(0, insets.systemWindowInsetTop, 0,
                insets.systemWindowInsetBottom)
            insets
        }
        setContentView(scroll)
        prefillFromIntent()
    }

    private fun addActionRadio(labelRes: Int, action: String) {
        val radio = RadioButton(this)
        radio.id = android.view.View.generateViewId()
        radio.text = getString(labelRes)
        radioIds[radio.id] = action
        actionGroup.addView(radio)
        if (action == TaskerPluginLogic.ACTION_TOGGLE) {
            actionGroup.check(radio.id)
        }
    }

    private fun prefillFromIntent() {
        val bundle = try {
            @Suppress("DEPRECATION")
            intent?.getBundleExtra(TaskerPluginReceiver.EXTRA_BUNDLE)
        } catch (e: Exception) {
            null
        } ?: return
        val command = TaskerPluginLogic.validate(
            TaskerPluginReceiver.bundleToMap(bundle)) ?: return
        for ((id, action) in radioIds) {
            if (action == command.action) actionGroup.check(id)
        }
        nameField.setText(command.profileName ?: "")
        idField.setText(command.profileId ?: "")
    }

    private fun saveAndFinish() {
        val action = radioIds[actionGroup.checkedRadioButtonId]
            ?: TaskerPluginLogic.ACTION_TOGGLE
        val values = LinkedHashMap<String, Any?>()
        values[TaskerPluginLogic.KEY_ACTION] = action
        val name = nameField.text?.toString()?.trim().orEmpty()
        val id = idField.text?.toString()?.trim().orEmpty()
        if (name.isNotEmpty()) {
            values[TaskerPluginLogic.KEY_PROFILE_NAME] = name
        }
        if (id.isNotEmpty()) {
            values[TaskerPluginLogic.KEY_PROFILE_ID] = id
        }
        val token = tokenField.text?.toString()?.trim().orEmpty()
        if (token.length < 8 || token.any { it.isWhitespace() }) {
            Toast.makeText(
                this, R.string.tasker_token_hint,
                Toast.LENGTH_LONG).show()
            return
        }
        // Per-config token (reaudit 39): add to the encrypted
        // set (legacy single token included), never replace
        // it, so earlier tasks keep working.
        val store = Store(this)
        val existingTokens = listOfNotNull(
            try { store.getSecretStr("taskerTokens") }
            catch (ignored: Throwable) { null },
            try { store.getSecretStr("taskerToken") }
            catch (ignored: Throwable) { null }).joinToString("\n")
        val mergedTokens = TaskerPluginLogic.addToken(
            existingTokens, token)
        if (mergedTokens == null) {
            Toast.makeText(
                this, R.string.tasker_token_limit,
                Toast.LENGTH_LONG).show()
            return
        }
        if (!store.setSecretStr("taskerTokens", mergedTokens)) {
            Toast.makeText(
                this, R.string.tasker_invalid_setting,
                Toast.LENGTH_LONG).show()
            return
        }
        values["token"] = token
        val command = TaskerPluginLogic.validate(values)
        if (command == null) {
            Toast.makeText(
                this, R.string.tasker_invalid_setting,
                Toast.LENGTH_LONG).show()
            return
        }
        // Saving a config in this activity is the user's explicit
        // opt-in to the plugin surface.
        try { Store(this).setBool("taskerEnabled", true) } catch (ignored: Throwable) { }
        val result = Intent()
        val bundleValues = LinkedHashMap<String, Any>(
            TaskerPluginLogic.toMap(command))
        bundleValues["token"] = token
        result.putExtra(
            TaskerPluginReceiver.EXTRA_BUNDLE,
            TaskerPluginReceiver.mapToBundle(bundleValues))
        result.putExtra(
            EXTRA_STRING_BLURB, TaskerPluginLogic.summary(command))
        setResult(RESULT_OK, result)
        finish()
    }

    companion object {
        const val ACTION_EDIT_SETTING: String =
            "com.twofortyfouram.locale.intent.action.EDIT_SETTING"
        const val EXTRA_STRING_BLURB: String =
            "com.twofortyfouram.locale.intent.extra.STRING_BLURB"
    }
}

/**
 * icyng://install?url=<https-url> entry point. Validates the
 * link and forwards the https URL to MainActivity in the
 * [InstallLinkLogic.EXTRA_INSTALL_URL] extra; MainActivity is
 * responsible for the import preview/confirm (integrator hook,
 * see report). An invalid link simply opens the app with no
 * extra, so nothing is fetched or imported implicitly.
 */
class InstallLinkActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val data = intent?.data
        val url = InstallLinkLogic.validate(
            data?.scheme,
            data?.host,
            data?.getQueryParameter(InstallLinkLogic.PARAM_URL))
        val open = Intent(this, MainActivity::class.java)
            .addFlags(
                Intent.FLAG_ACTIVITY_CLEAR_TOP or
                    Intent.FLAG_ACTIVITY_SINGLE_TOP)
        if (url != null) {
            open.putExtra(InstallLinkLogic.EXTRA_INSTALL_URL, url)
        }
        try {
            startActivity(open)
        } catch (ignored: Throwable) {
        }
        finish()
    }
}
