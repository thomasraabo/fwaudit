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

  // Output page: copy to clipboard (the file is only downloaded when the user clicks Download file)
  var copy = document.getElementById('copy'), content = document.getElementById('content');
  if (copy && content) copy.addEventListener('click', function () {
    navigator.clipboard.writeText(content.textContent).then(function () {
      copy.textContent = 'Copied';
      setTimeout(function () { copy.textContent = 'Copy'; }, 1500);
    }, function () { copy.textContent = 'Copy failed'; });
  });

  // Foldable categories: expand/collapse all, and open the category when jumping to a finding (e.g. from "Fix first")
  document.querySelectorAll('[data-fold]').forEach(function (b) {
    b.addEventListener('click', function () {
      var open = b.dataset.fold === 'open', sec = b.closest('section');
      sec.querySelectorAll('details.catgroup').forEach(function (d) { d.open = open; });
    });
  });
  function reveal(hash) {
    if (!hash || hash.length < 2) return;
    var el = document.getElementById(hash.slice(1));
    if (!el) return;
    for (var p = el; p; p = p.parentElement) { if (p.tagName === 'DETAILS') p.open = true; }
    el.scrollIntoView({ block: 'start' });
  }
  document.querySelectorAll('a[href^="#f-"]').forEach(function (a) {
    a.addEventListener('click', function (e) { e.preventDefault(); history.replaceState(null, '', a.getAttribute('href')); reveal(a.getAttribute('href')); });
  });
  if (location.hash.indexOf('#f-') === 0) reveal(location.hash);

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
