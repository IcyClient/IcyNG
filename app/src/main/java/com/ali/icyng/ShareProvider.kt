package com.ali.icyng

import android.content.ContentProvider
import android.content.ContentValues
import android.database.Cursor
import android.net.Uri
import android.os.ParcelFileDescriptor
import java.io.File
import java.io.FileNotFoundException
import java.io.IOException

/** Read-only provider for sharing a generated config QR PNG and
 *  the sanitized log text. Only .png/.txt files under cache/share
 *  are served, resolved canonically so symlinks/traversal cannot
 *  escape the share dir. Update is notify-only: no APK is ever
 *  served here. No writes. */
open class ShareProvider : ContentProvider() {
    override fun onCreate(): Boolean {
        return true
    }
    override fun openFile(uri: Uri,  mode: String): ParcelFileDescriptor? {
        if (!("r".equals(mode))) {
            throw FileNotFoundException("read-only")
        }
        var name: String? = (uri)!!.getLastPathSegment()
        if ((((((name == null) || (name)!!.contains("/")) || (name)!!.contains("\\")) || (name)!!.contains("..")) || ((name)!!.indexOf('\u0000') >= 0))) {
            throw FileNotFoundException("bad name")
        }
        var lowerName: String? = (name)!!.lowercase(java.util.Locale.ROOT)
        if (!((lowerName)!!.endsWith(".png"))
                && !((lowerName)!!.endsWith(".txt"))) {
            throw FileNotFoundException("bad type")
        }
        var dir: File? = File((getContext())!!.getCacheDir(), "share")
        try {
            var dirPath: String? = (dir)!!.getCanonicalPath()
            var f: File? = File(dir, name).getCanonicalFile()
            if (!(((f)!!.getPath())!!.startsWith(((dirPath + File.separator))!!))) {
                throw FileNotFoundException("outside share dir")
            }
            return ParcelFileDescriptor.`open`(f, ParcelFileDescriptor.MODE_READ_ONLY)
        } catch (e: IOException) {
            throw FileNotFoundException("unreadable")
        }
    }
    override fun getType(uri: Uri): String? {
        var name: String? = (uri)!!.getLastPathSegment()
        var lower: String? = (if ((name == null)) "" else (name)!!.lowercase(java.util.Locale.ROOT))
        if ((lower)!!.endsWith(".png")) {
            return "image/png"
        }
        if ((lower)!!.endsWith(".txt")) {
            return "text/plain"
        }
        return null
    }
    override fun query(u: Uri,  p: Array<String?>?,  s: String?,  a: Array<String?>?,  o: String?): Cursor? {
        return null
    }
    override fun insert(u: Uri,  v: ContentValues?): Uri? {
        return null
    }
    override fun delete(u: Uri,  s: String?,  a: Array<String?>?): Int {
        return 0
    }
    override fun update(u: Uri,  v: ContentValues?,  s: String?,  a: Array<String?>?): Int {
        return 0
    }
}
