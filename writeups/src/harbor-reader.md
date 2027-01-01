# Harbor Reader

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** android
**Flag:** `0xVO1D{js_br1dg3_r34ds_y0ur_d4t4b4s3}`

---

Harbor Reader is an RSS reader APK. The account has a Reader+ subscription and
the UI shows the subscriber ID masked as `•••CORAL`. The description says the
article WebView registers a JavaScript bridge before it knows which page will
load, so any page opened in it gets the bridge. I need the unmasked subscriber
ID, and then whatever the Reader+ entitlement returns for it.

![Harbor Reader, feed masked](../images/writeups/0xv01d-final-exploit-2026-harbor-reader-1.webp "1080x1920")

## Reading the app

`ArticleActivity` is exported and takes a URL three ways: an `url` string extra,
`harbor://open?url=...` via an `intent-filter`, or an `ACTION_SEND` text extra.
It then enables JavaScript, `setAllowFileAccess(true)`,
`setAllowFileAccessFromFileURLs(true)` and
`setAllowUniversalAccessFromFileURLs(true)`, and calls
`addJavascriptInterface(new HarborBridge(this), "Harbor")` before `loadUrl`.

The bridge has four methods. `getConfig("subscriber")` returns the same masked
`•••CORAL` label as the feed, plus `cacheRoot` and `bridgeVersion`. `readCached`
reads `new File(new File(getCacheDir(), "articles"), name)`, base64-encodes it
and returns it, with no path check. `redeem(name, arg)` calls the native
`ReaderNative.openSeal(name, arg)`. `report` just logs.

So the shape is: any page in this WebView can call `Harbor`, and the subscriber
ID lives in `reader.db`, which `readCached` can reach by walking out of the
cache directory.

## Getting the subscriber ID

I first opened a page served from the host at `http://10.0.2.2:8000` with
`harbor://open?url=...`. The bridge was there and
`Harbor.readCached("../../databases/reader.db")` ran, but returned 0 base64
chars: `/data/user/0/com.harborlabs.reader/cache/articles` does not exist, and
Linux needs every directory in the path to exist before it resolves `..`. So
the traversal failed on the missing `articles` directory.

![Harbor Reader, bridge readcached empty](../images/writeups/0xv01d-final-exploit-2026-harbor-reader-2.webp "1080x1920")

The WebView's file access settings give the page another way to the same file.
I pushed the page to `/data/local/tmp/exploit.html`, opened it with
`harbor://open?url=file:///data/local/tmp/exploit.html`, and had it XHR
`file:///data/user/0/com.harborlabs.reader/databases/reader.db`. Under the
`file://` origin with universal access enabled the `arraybuffer` came back,
36864 bytes starting with `SQLite format 3`, and the `account` table string
`HL-7731-CORAL` was in it. The page then called
`Harbor.redeem("reader-plus", "HL-7731-CORAL")`, which returned the flag
directly.

![Harbor Reader, exploit page](../images/writeups/0xv01d-final-exploit-2026-harbor-reader-3.webp "1080x1920")

The page is saved as `exploit.html`. The reproduction on the emulator was:

```
adb install -r "Harbor Reader.apk"
adb push exploit.html /data/local/tmp/exploit.html
adb shell chmod 644 /data/local/tmp/exploit.html
adb shell am start -a android.intent.action.VIEW \
    -d "harbor://open?url=file:///data/local/tmp/exploit.html"
```

and logcat confirms the native call:

```
I harbor.article: loading article file:///data/local/tmp/exploit.html
D harbor.bridge: redeem reader-plus
D harbor.seal: entitlement reader-plus opened for subscriber HL-...
```

## What the native side computes

`openSeal` is small. It requires the entitlement name to be `reader-plus`
(`strcmp` against the string at `.rodata` offset 0x637), then builds
`subscriber + ":harbor-entitlement-v4"`, SHA-256s it, and generates a 37-byte
result by XORing the constant at 0x6b0 with `SHA256(digest || counter)` blocks.
It does not base64 the result; it returns those bytes as a UTF-8 string.

`solve.py` runs the shipped `lib/x86_64/libreader.so` from the APK unmodified
under Unicorn, with stubs only for the JNI env and `__android_log_print`, and
prints what `openSeal` returns:

```
$ python3 solve.py
[harbor.seal] entitlement %s opened for subscriber %.3s...
0xVO1D{js_br1dg3_r34ds_y0ur_d4t4b4s3}
```

The control with a different entitlement name is rejected by the same code:

```
$ python3 solve.py reader-minus HL-7731-CORAL
[harbor.seal] no sealed payload for entitlement %s
```

Flag:

```
0xVO1D{js_br1dg3_r34ds_y0ur_d4t4b4s3}
```
