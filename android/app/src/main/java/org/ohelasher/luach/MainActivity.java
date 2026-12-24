package org.ohelasher.luach;

import android.Manifest;
import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.View;
import android.view.WindowManager;
import android.webkit.PermissionRequest;
import android.webkit.RenderProcessGoneDetail;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import com.google.androidbrowserhelper.trusted.LauncherActivity;
import com.google.androidbrowserhelper.trusted.TwaProviderPicker;

/** בטאבלט ובטלפון: נפתח דרך כרום, עם כל היכולות שלו. בטלוויזיה, או בלי כרום: חלון עצמאי במסך מלא. */
public class MainActivity extends Activity {
  private static final int FILES = 7, MIC = 8;
  private WebView web;
  private ValueCallback<Uri[]> files;
  private PermissionRequest mic;
  private final Handler later = new Handler(Looper.getMainLooper());

  @Override protected void onCreate(Bundle state) {
    super.onCreate(state);
    PackageManager pm = getPackageManager();
    boolean tv = pm.hasSystemFeature(PackageManager.FEATURE_LEANBACK) || pm.hasSystemFeature("android.hardware.type.television");
    if (!tv && TwaProviderPicker.pickProvider(pm).launchMode == TwaProviderPicker.LaunchMode.TRUSTED_WEB_ACTIVITY) {
      startActivity(new Intent(this, LauncherActivity.class));
      finish();
      return;
    }
    getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
    open();
  }

  private boolean ours(Uri u) { return "https".equals(u.getScheme()) && Uri.parse(getString(R.string.url)).getHost().equals(u.getHost()); }

  private void open() {
    web = new WebView(this);
    web.setBackgroundColor(getColor(R.color.brand));
    WebSettings s = web.getSettings();
    s.setJavaScriptEnabled(true);
    s.setDomStorageEnabled(true);
    s.setMediaPlaybackRequiresUserGesture(false);
    s.setUseWideViewPort(true);
    s.setLoadWithOverviewMode(true);
    s.setAllowFileAccess(false);
    web.setWebViewClient(new WebViewClient() {
      @Override public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest r) {
        if (!r.isForMainFrame() || ours(r.getUrl())) return false;
        try { startActivity(new Intent(Intent.ACTION_VIEW, r.getUrl())); } catch (ActivityNotFoundException e) { /* אין דפדפן */ }
        return true;
      }
      @Override public void onReceivedError(WebView v, WebResourceRequest r, WebResourceError e) {
        if (!r.isForMainFrame()) return;
        v.loadDataWithBaseURL(null, "<body dir=rtl style='background:#0f5b66;color:#fff;font:28px sans-serif;display:grid;place-items:center;height:90vh'>אין חיבור לאינטרנט. מנסים שוב...</body>", "text/html", "utf-8", null);
        later.postDelayed(() -> { if (web != null) web.loadUrl(getString(R.string.url)); }, 15000);
      }
      @Override public boolean onRenderProcessGone(WebView v, RenderProcessGoneDetail d) { recreate(); return true; }
    });
    web.setWebChromeClient(new WebChromeClient() {
      @Override public void onPermissionRequest(PermissionRequest r) {
        boolean audio = ours(r.getOrigin()) && r.getResources().length == 1 && PermissionRequest.RESOURCE_AUDIO_CAPTURE.equals(r.getResources()[0]);
        if (!audio) { r.deny(); return; }
        if (checkSelfPermission(Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED) { r.grant(r.getResources()); return; }
        mic = r;
        requestPermissions(new String[] {Manifest.permission.RECORD_AUDIO}, MIC);
      }
      @Override public boolean onShowFileChooser(WebView v, ValueCallback<Uri[]> cb, FileChooserParams p) {
        if (files != null) files.onReceiveValue(null);
        files = cb;
        Intent i = p.createIntent();
        if (p.getMode() == FileChooserParams.MODE_OPEN_MULTIPLE) i.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true);
        try { startActivityForResult(i, FILES); return true; } catch (ActivityNotFoundException e) { files = null; return false; }
      }
    });
    setContentView(web);
    immerse();
    web.loadUrl(getString(R.string.url));
  }

  @Override protected void onActivityResult(int req, int res, Intent data) {
    super.onActivityResult(req, res, data);
    if (req != FILES || files == null) return;
    Uri[] out = null;
    if (res == RESULT_OK && data != null) {
      if (data.getClipData() != null) { out = new Uri[data.getClipData().getItemCount()]; for (int i = 0; i < out.length; i++) out[i] = data.getClipData().getItemAt(i).getUri(); }
      else if (data.getData() != null) out = new Uri[] {data.getData()};
    }
    files.onReceiveValue(out);
    files = null;
  }

  @Override public void onRequestPermissionsResult(int req, String[] p, int[] g) {
    super.onRequestPermissionsResult(req, p, g);
    if (req != MIC || mic == null) return;
    if (g.length > 0 && g[0] == PackageManager.PERMISSION_GRANTED) mic.grant(mic.getResources()); else mic.deny();
    mic = null;
  }

  @SuppressWarnings("deprecation")
  private void immerse() { getWindow().getDecorView().setSystemUiVisibility(View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY | View.SYSTEM_UI_FLAG_FULLSCREEN | View.SYSTEM_UI_FLAG_HIDE_NAVIGATION | View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN | View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION | View.SYSTEM_UI_FLAG_LAYOUT_STABLE); }
  @Override public void onWindowFocusChanged(boolean f) { super.onWindowFocusChanged(f); if (f && web != null) immerse(); }
  @SuppressWarnings("deprecation")
  @Override public void onBackPressed() { if (web != null && web.canGoBack()) web.goBack(); else super.onBackPressed(); }
  @Override protected void onDestroy() { later.removeCallbacksAndMessages(null); if (web != null) { web.destroy(); web = null; } super.onDestroy(); }
}
