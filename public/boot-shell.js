// Boot shell watchdog (upstream v0.9.2 adapted): if the main bundle has
// not mounted within 12s, the shell is still in #app — surface an error
// with a reload button instead of a silent white screen. If render()
// replaced #app contents, the shell is gone and this is a no-op.
(function () {
  setTimeout(function () {
    var shell = document.getElementById('boot-shell');
    if (!shell) return;
    shell.innerHTML =
      '<div style="font-size:15px;color:#333;margin-bottom:8px">叠号启动超时</div>' +
      '<div style="font-size:13px;color:#777;margin-bottom:16px">界面未能在 12 秒内加载完成，可能是启动异常。</div>' +
      '<button id="boot-shell-reload" style="padding:8px 20px;border:1px solid #ccc;border-radius:8px;background:#fff;cursor:pointer;font-size:14px">重新加载</button>';
    var btn = document.getElementById('boot-shell-reload');
    if (btn) btn.addEventListener('click', function () { location.reload(); });
  }, 12000);
})();
