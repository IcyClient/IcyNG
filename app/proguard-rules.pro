# IcyNG release minify rules (v2.56). Used by R8 in
# build-manual.sh and by Gradle release builds.
# Native/JNI surface: libv2ray + gomobile runtime are called
# from native code by name (aar proguard.txt says the same).
-keep class go.** { *; }
-keep class libv2ray.** { *; }
# Manifest components are instantiated by the framework by name.
-keep public class * extends android.app.Activity { <init>(); }
-keep public class * extends android.app.Service { <init>(); }
-keep public class * extends android.content.BroadcastReceiver { <init>(); }
-keep public class * extends android.content.ContentProvider { <init>(); }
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
