[app]
title = Vault X
package.name = vaultx
package.domain = org.cart3r
source.dir = .
source.include_exts = py,json,png,jpg,kv,atlas
version = 1.0.0
requirements = python3,kivy,pyaes
orientation = portrait
fullscreen = 0

[buildozer]
log_level = 2
warn_on_root = 1

[android]
android.api = 35
android.minapi = 23
android.archs = arm64-v8a
android.private_storage = True
android.accept_sdk_license = True
android.permissions =
p4a.branch = master
