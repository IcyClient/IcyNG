# IcyNG release minify rules (v2.56). Used by R8 in
# build-manual.sh and by Gradle release builds.
# Native/JNI surface: libv2ray + gomobile runtime are called
# from native code by name (aar proguard.txt says the same).
-keep class go.** { *; }
-keep class libv2ray.** { *; }
# Manifest components are instantiated by the framework by name.
# The Application subclass is instantiated first, before any
# activity: without this keep R8 shrank/renamed IcyApp (only
# referenced from the manifest) and vc32400 crashed instantly
# with ClassNotFoundException: com.ali.icyng.IcyApp.
-keep public class * extends android.app.Application { <init>(); }
-keep class com.ali.icyng.IcyApp { <init>(); }
-keep public class * extends android.app.Activity { <init>(); }
-keep public class * extends android.app.Service { <init>(); }
-keep public class * extends android.content.BroadcastReceiver { <init>(); }
-keep public class * extends android.content.ContentProvider { <init>(); }
# Reflection by name (Updater.scheduleNextCheck): Store and the
# alarm receiver are looked up as strings, so their names and the
# reflected constructor/method must survive R8 unchanged.
-keep class com.ali.icyng.Store {
    <init>(android.content.Context);
    public long getLong(java.lang.String, long);
}
-keep class com.ali.icyng.UpdateAlarmReceiver { <init>(); }
# JNI-registered native methods keep their names.
-keepclasseswithmembernames class * {
    native <methods>;
}
# Enum values()/valueOf() may be reached reflectively.
-keepclassmembers enum * {
    public static **[] values();
    public static ** valueOf(java.lang.String);
}
-keepattributes *Annotation*,Signature,InnerClasses,EnclosingMethod
-dontwarn java.lang.invoke.**
-keep class kotlin.Metadata { *; }
-dontwarn kotlin.**
-dontwarn org.jetbrains.annotations.**

# Hev TUN JNI contract (vc32800, pinned AAR class).
-keep class hev.htproxy.** { *; }
