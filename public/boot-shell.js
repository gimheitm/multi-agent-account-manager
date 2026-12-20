// Boot shell watchdog (upstream v0.9.2 adapted): if the main bundle has
// not mounted within 12s, the shell is still in #app — surface an error
// with a reload button instead of a silent white screen. If render()
// replaced #app contents, the shell is gone and this is a no-op.
(function () {
  setTimeout(function () {
    var shell = document.getElementById('boot-shell');
    if (!shell) return;
    shell.innerHTML =
      '<div class="boot-timeout-title">叠号启动超时</div>' +
      '<div class="boot-timeout-desc">界面未能在 12 秒内加载完成，可能是启动异常。</div>' +
      '<button id="boot-shell-reload" class="boot-reload-btn">重新加载</button>';
    var btn = document.getElementById('boot-shell-reload');
    if (btn) btn.addEventListener('click', function () { location.reload(); });
  }, 12000);
})();
