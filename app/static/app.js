(function () {
  // Upload: vis filnavn og træk-og-slip
  var drop = document.getElementById('drop'), inp = document.getElementById('config'), fname = document.getElementById('fname');
  if (drop && inp) {
    inp.addEventListener('change', function () { if (inp.files[0]) fname.textContent = inp.files[0].name; });
    ['dragenter', 'dragover'].forEach(function (ev) { drop.addEventListener(ev, function (e) { e.preventDefault(); drop.classList.add('over'); }); });
    ['dragleave', 'drop'].forEach(function (ev) { drop.addEventListener(ev, function (e) { e.preventDefault(); drop.classList.remove('over'); }); });
    drop.addEventListener('drop', function (e) {
      if (e.dataTransfer.files.length) { inp.files = e.dataTransfer.files; fname.textContent = inp.files[0].name; }
    });
  }

  var form = document.getElementById('rf');
  if (!form) return;
  var rid = form.dataset.rid, key = 'fwaudit:' + rid;

  // Husk valg, status og noter i browseren, så de overlever en genindlæsning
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

  var pr = document.getElementById('print');
  if (pr) pr.addEventListener('click', function () {
    document.querySelectorAll('details.finding').forEach(function (d) { d.open = true; });
    window.print();
  });

  var btn = document.getElementById('runai'), status = document.getElementById('aistatus');
  if (btn) btn.addEventListener('click', function () {
    btn.disabled = true;
    var t0 = Date.now();
    var timer = setInterval(function () {
      status.textContent = 'Analyserer… ' + Math.round((Date.now() - t0) / 1000) + ' sek. (gratis modeller kan tage 1-3 minutter)';
    }, 1000);
    var body = new FormData();
    body.append('strict', document.getElementById('strict').checked ? '1' : '0');
    fetch('/r/' + encodeURIComponent(rid) + '/ai', { method: 'POST', body: body })
      .then(function (r) { return r.json().then(function (j) { return { ok: r.ok, j: j }; }); })
      .then(function (res) {
        clearInterval(timer);
        if (!res.ok) { status.textContent = res.j.error || 'Fejl'; btn.disabled = false; return; }
        save();
        location.hash = 'ai';
        location.reload();
      })
      .catch(function () { clearInterval(timer); status.textContent = 'Netværksfejl. Prøv igen.'; btn.disabled = false; });
  });
})();
