# DiLinkOpt (宋享清风) R8 Full Mode Keep Rules

# JNA (UniFFI native FFI layer)
-keep class com.sun.jna.** { *; }
-keep class * implements com.sun.jna.** { *; }
-keepclassmembers class * extends com.sun.jna.Structure {
    public <fields>;
    public <methods>;
}
-dontwarn com.sun.jna.**

# UniFFI generated Rust bindings & callback interfaces
-keep class uniffi.dilinkopt_ffi.** { *; }
-keep interface uniffi.dilinkopt_ffi.** { *; }
-keep class * implements uniffi.dilinkopt_ffi.** { *; }
-keepclassmembers class uniffi.dilinkopt_ffi.** { *; }
-dontwarn uniffi.dilinkopt_ffi.**

# Shizuku API & UserService AIDL
-keep class rikka.shizuku.** { *; }
-dontwarn rikka.shizuku.**
-keep class io.dilinkopt.car.IDiLinkOptUserService** { *; }
-keep class io.dilinkopt.car.bridge.ShizukuUserService { *; }

# Keep static manifest receivers
-keep class io.dilinkopt.car.bridge.SelfUpdateStatusReceiver { *; }
-keep class io.dilinkopt.car.bridge.PackageReplacedReceiver { *; }
