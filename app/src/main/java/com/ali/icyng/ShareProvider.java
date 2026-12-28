package com.ali.icyng;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.database.Cursor;
import android.net.Uri;
import android.os.ParcelFileDescriptor;

import java.io.File;
import java.io.FileNotFoundException;

/** Read-only provider for sharing a generated config QR PNG and
 *  the verified update APK from the app cache. Only files under
 *  cache/share and cache/update are served; no traversal/writes. */
public class ShareProvider extends ContentProvider {
    @Override public boolean onCreate() { return true; }

    @Override
    public ParcelFileDescriptor openFile(Uri uri, String mode)
            throws FileNotFoundException {
        if (!"r".equals(mode)) throw new FileNotFoundException("read-only");
        String name = uri.getLastPathSegment();
        if (name == null || name.contains("/") || name.contains(".."))
            throw new FileNotFoundException("bad name");
        String sub = name.endsWith(".apk") ? "update" : "share";
        File dir = new File(getContext().getCacheDir(), sub);
        File f = new File(dir, name);
        if (!f.getAbsolutePath().startsWith(dir.getAbsolutePath()))
            throw new FileNotFoundException("outside share dir");
        return ParcelFileDescriptor.open(f, ParcelFileDescriptor.MODE_READ_ONLY);
    }

    @Override public String getType(Uri uri) {
        String name = uri.getLastPathSegment();
        return name != null && name.endsWith(".apk")
                ? "application/vnd.android.package-archive"
                : "image/png";
    }
    @Override public Cursor query(Uri u, String[] p, String s,
            String[] a, String o) { return null; }
    @Override public Uri insert(Uri u, ContentValues v) { return null; }
    @Override public int delete(Uri u, String s, String[] a) { return 0; }
    @Override public int update(Uri u, ContentValues v, String s,
            String[] a) { return 0; }
}
