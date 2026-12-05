(function () {
  // Upload: show the file name and support drag and drop
  var drop = document.getElementById('drop'), inp = document.getElementById('config'), fname = document.getElementById('fname');
  if (drop && inp) {
    inp.addEventListener('change', function () { if (inp.files[0]) fname.textContent = inp.files[0].name; });
    ['dragenter', 'dragover'].forEach(function (ev) { drop.addEventListener(ev, function (e) { e.preventDefault(); drop.classList.add('over'); }); });
    ['dragleave', 'drop'].forEach(function (ev) { drop.addEventListener(ev, function (e) { e.preventDefault(); drop.classList.remove('over'); }); });
    drop.addEventListener('drop', function (e) {
      if (e.dataTransfer.files.length) { inp.files = e.dataTransfer.files; fname.textContent = inp.files[0].name; }
    });
  }

  // Output page: start the download automatically and offer copy to clipboard
  var dl = document.getElementById('dl');
  if (dl && dl.dataset.auto === '1') {
    setTimeout(function () { dl.click(); }, 300);
  }
  var copy = document.getElementById('copy'), content = document.getElementById('content');
  if (copy && content) copy.addEventListener('click', function () {
    navigator.clipboard.writeText(content.textContent).then(function () {
      copy.textContent = 'Copied';
      setTimeout(function () { copy.textContent = 'Copy'; }, 1500);
    }, function () { copy.textContent = 'Copy failed'; });
  });

  var form = document.getElementById('rf');
  if (!form) return;
  var rid = form.dataset.rid, key = 'fwaudit:' + rid;

  // Remember selections, status and notes in the browser so they survive a reload
  function save() {
    var d = {};
    Array.prototype.forEach.call(form.elements, function (el) {
      if (!el.name) return;
      d[el.name + (el.type === 'checkbox' ? ':' + el.value : '')] = el.type === 'checkbox' ? el.checked : el.value;
    });
    try { sessionStorage.setItem(key, JSON.stringify(d)); } catch (e) {}
  }
  try {
    var d = JSON.parse(sessionStorage.getItem(key) || 'null');
    if (d) Array.prototype.forEach.call(form.elements, function (el) {
      if (!el.name) return;
      var k = el.name + (el.type === 'checkbox' ? ':' + el.value : '');
      if (!(k in d)) return;
      if (el.type === 'checkbox') el.checked = d[k]; else el.value = d[k];
    });
  } catch (e) {}
  form.addEventListener('change', save);
  form.addEventListener('input', save);
  form.addEventListener('submit', save);

  var btn = document.getElementById('runai'), status = document.getElementById('aistatus');
  if (btn) btn.addEventListener('click', function () {
    btn.disabled = true;
    var t0 = Date.now();
    var timer = setInterval(function () {
      status.textContent = 'Analysing… ' + Math.round((Date.now() - t0) / 1000) + ' s (free models can take 1-3 minutes)';
    }, 1000);
    var body = new FormData();
    body.append('strict', document.getElementById('strict').checked ? '1' : '0');
    fetch('/r/' + encodeURIComponent(rid) + '/ai', { method: 'POST', body: body })
      .then(function (r) { return r.json().then(function (j) { return { ok: r.ok, j: j }; }); })
      .then(function (res) {
        clearInterval(timer);
        if (!res.ok) { status.textContent = res.j.error || 'Error'; btn.disabled = false; return; }
        save();
        location.hash = 'ai';
        location.reload();
      })
      .catch(function () { clearInterval(timer); status.textContent = 'Network error. Try again.'; btn.disabled = false; });
  });
})();
