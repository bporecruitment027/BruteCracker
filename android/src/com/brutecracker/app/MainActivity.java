package com.brutecracker.app;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.database.Cursor;
import android.provider.OpenableColumns;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;

/**
 * BruteCracker Android shell: a WebView hosting the offline web UI
 * (assets/www), with the native Java engine exposed via Bridge.
 * No network, no storage permissions - files arrive through the
 * system picker grants only.
 */
public class MainActivity extends Activity {
    private static final int FILE_CHOOSER_REQUEST = 1001;
    static final int PICK_FILE_REQUEST = 1002;
    private WebView webView;
    private static MainActivity instance = null;

    static void notifyFilePicked(String kind) {
        MainActivity a = instance;
        if (a == null || a.webView == null) return;
        try {
            a.webView.evaluateJavascript(
                    "window.onNativeFilePicked && window.onNativeFilePicked('" + kind + "')", null);
        } catch (Exception ignored) {
        }
    }
    private ValueCallback<Uri[]> filePathCallback;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        instance = this;
        webView = new WebView(this);
        WebSettings settings = webView.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setAllowFileAccess(true);
        settings.setAllowContentAccess(false);
        settings.setDomStorageEnabled(true);
        webView.setWebViewClient(new WebViewClient());
        webView.setWebChromeClient(new WebChromeClient() {
            @Override
            public boolean onShowFileChooser(WebView view,
                                             ValueCallback<Uri[]> callback,
                                             android.webkit.WebChromeClient.FileChooserParams params) {
                if (filePathCallback != null) {
                    filePathCallback.onReceiveValue(null);
                }
                filePathCallback = callback;
                Intent intent;
                try {
                    intent = params.createIntent();
                } catch (Exception e) {
                    filePathCallback = null;
                    return false;
                }
                try {
                    startActivityForResult(intent, FILE_CHOOSER_REQUEST);
                } catch (Exception e) {
                    filePathCallback = null;
                    return false;
                }
                return true;
            }
        });
        webView.addJavascriptInterface(new Bridge(), "AndroidBridge");
        Bridge.hostActivity = this;
        setContentView(webView);
        webView.loadUrl("file:///android_asset/www/index.html");
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == PICK_FILE_REQUEST) {
            String kind = Bridge.pendingPickKind != null ? Bridge.pendingPickKind : "hash";
            if (resultCode == RESULT_OK && data != null && data.getData() != null) {
                readPickedFile(kind, data.getData());
            }
            return;
        }
        if (requestCode != FILE_CHOOSER_REQUEST) return;
        if (filePathCallback == null) return;
        Uri[] results = null;
        if (resultCode == RESULT_OK && data != null && data.getData() != null) {
            results = new Uri[]{data.getData()};
        }
        filePathCallback.onReceiveValue(results);
        filePathCallback = null;
    }

    /** Read a picked document's bytes natively (no base64 through the
     *  WebView), stash them in Bridge, and tell the page which slot filled. */
    private void readPickedFile(String kind, Uri uri) {
        String name = "file";
        byte[] bytes = null;
        String error = null;
        try {
            Cursor c = null;
            try {
                c = getContentResolver().query(uri, null, null, null, null);
                if (c != null && c.moveToFirst()) {
                    int idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                    if (idx >= 0) {
                        String n = c.getString(idx);
                        if (n != null && !n.isEmpty()) name = n;
                    }
                }
            } catch (Exception ignored) {
            } finally {
                if (c != null) c.close();
            }
            InputStream in = getContentResolver().openInputStream(uri);
            if (in == null) throw new Exception("no input stream for that file");
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) > 0) bos.write(buf, 0, n);
            in.close();
            bytes = bos.toByteArray();
            if (bytes.length == 0) { error = "that file is empty"; bytes = null; }
        } catch (OutOfMemoryError oom) {
            error = "file is too large to load into memory";
            bytes = null;
        } catch (Exception e) {
            error = e.getClass().getSimpleName() + ": " + e.getMessage();
            bytes = null;
        }
        Bridge.setPickedFile(kind, bytes, name, error);
        try {
            webView.evaluateJavascript(
                    "window.onNativeFilePicked && window.onNativeFilePicked('" + kind + "')", null);
        } catch (Exception ignored) {
        }
    }

    @Override
    public void onBackPressed() {
        if (webView != null && webView.canGoBack()) {
            webView.goBack();
        } else {
            super.onBackPressed();
        }
    }

    @Override
    protected void onDestroy() {
        if (webView != null) {
            webView.destroy();
        }
        super.onDestroy();
    }
}
