# Mobile fixtures

`adbkeyboard.apk` is the real package `com.android.adbkeyboard` 1.0 from the F-Droid repository
(`https://f-droid.org/repo/com.android.adbkeyboard_1.apk`, 12,123 bytes), fetched on 10 December
2026 and committed here so the manifest parser is tested against a package a build tool produced
rather than against bytes a test author wrote. The app is Apache-2.0 licensed; its source is in
the F-Droid repository. Nothing in it is modified.

What it exercises: a binary `AndroidManifest.xml` with a `uses-sdk` element, an application
element with an explicit `android:allowBackup`, one service exported through an intent filter and
protected by a permission, a `META-INF` signature, and no network or backup config.

The larger package used for the cross-check in the run report (`org.fdroid.fdroid` 2.0.1,
12,537,183 bytes) is not committed: it is 12 MB and its numbers are recorded in the report and in
`/downloads/saqr-mobile-audit.log`.
