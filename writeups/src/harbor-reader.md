# Harbor Reader

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** android
**Flag:** `0xVO1D{js_br1dg3_r34ds_y0ur_d4t4b4s3}`

---

rss reader app. the UI show the subscriber as ...CORAL so the id is mask. ArticleActivity is export, it take a url from extra or harbor://open?url= and it turn javascript on, file access on, universal access from file url on, then addJavascriptInterface(new HarborBridge(this), "Harbor") before loadUrl. so the bridge is for any page.

Harbor.getConfig give cacheRoot. readCached do new File(new File(getCacheDir(), "articles"), name) and base64 it, no check. so i try readCached("../../databases/reader.db") from a http page, result is 0 base64 char, empty string. i confuse for a while. cache/articles not exist and linux need every component before it resolve the .. so the .. do nothing. stupid.

then i look again the webview setting, allowUniversalAccessFromFileURLs is true. push exploit.html to /data/local/tmp and open harbor://open?url=file:///data/local/tmp/exploit.html. now the page xhr file:///data/user/0/com.harborlabs.reader/databases/reader.db, get 36864 bytes start with "SQLite format 3", account table have HL-7731-CORAL. call Harbor.redeem("reader-plus", "HL-7731-CORAL") and get the flag direct.

```
adb shell am start -a android.intent.action.VIEW -d "harbor://open?url=file:///data/local/tmp/exploit.html"
```

`0xVO1D{js_br1dg3_r34ds_y0ur_d4t4b4s3}`

## Screenshots

![Harbor Reader, feed masked](../images/writeups/0xv01d-final-exploit-2026-harbor-reader-1.webp "1080x1920")

![Harbor Reader, bridge readcached empty](../images/writeups/0xv01d-final-exploit-2026-harbor-reader-2.webp "1080x1920")

![Harbor Reader, exploit page](../images/writeups/0xv01d-final-exploit-2026-harbor-reader-3.webp "1080x1920")
