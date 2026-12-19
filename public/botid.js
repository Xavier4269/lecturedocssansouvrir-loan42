// Vercel BotID : les formulaires protégés (connexion, mot de passe oublié) sont envoyés en fetch,
// seul moyen pour que la preuve « vrai navigateur » accompagne la demande. Chargé uniquement sur Vercel
// (voir src/lib/botid.ts). En cas d'échec du script, le formulaire part normalement.
(function () {
  'use strict';

  var script = document.currentScript;
  var routes;
  try { routes = JSON.parse(script.getAttribute('data-routes') || '[]'); } catch (err) { return; }

  function protectedRoute(form) {
    if ((form.getAttribute('method') || 'get').toLowerCase() !== 'post') return false;
    var url = new URL(form.getAttribute('action') || location.href, location.href);
    if (url.origin !== location.origin) return false;
    return routes.some(function (r) { return r.method === 'POST' && r.path === url.pathname; });
  }

  if (!Array.prototype.some.call(document.forms, protectedRoute)) return;

  // Le module de Vercel lit process.env.NODE_ENV, défini habituellement par un outil de build.
  if (!window.process) window.process = { env: { NODE_ENV: 'production' } };
  var ready = import('/static/botid-client.mjs?v=1').then(function (m) { m.initBotId({ protect: routes }); });
  ready.catch(function (err) { console.error('BotID : module non chargé', err); });

  function timeout(ms) {
    return new Promise(function (_, reject) { setTimeout(function () { reject(new Error('délai dépassé')); }, ms); });
  }

  function show(html) {
    var doc = new DOMParser().parseFromString(html, 'text/html');
    document.title = doc.title;
    document.body.replaceWith(document.adoptNode(doc.body));
    window.scrollTo(0, 0);
    var focus = document.querySelector('[autofocus]');
    if (focus) focus.focus();
  }

  document.addEventListener('submit', function (e) {
    var form = e.target;
    if (e.defaultPrevented || !protectedRoute(form)) return;
    e.preventDefault();
    if (form.getAttribute('data-botid-busy')) return;
    form.setAttribute('data-botid-busy', '1');
    var buttons = form.querySelectorAll('button, input[type="submit"]');
    Array.prototype.forEach.call(buttons, function (b) { b.disabled = true; });

    var data = new FormData(form);
    if (e.submitter && e.submitter.name) data.append(e.submitter.name, e.submitter.value);
    var url = new URL(form.getAttribute('action') || location.href, location.href).href;

    Promise.race([
      ready.then(function () {
        return fetch(url, {
          method: 'POST',
          body: new URLSearchParams(data),
          credentials: 'same-origin',
          headers: { 'X-Botid-Form': '1' },
        });
      }),
      timeout(20000),
    ]).then(function (res) {
      var next = res.headers.get('X-Botid-Location');
      if (next) { location.assign(next); return; }
      return res.text().then(show);
    }).catch(function (err) {
      console.error('BotID : envoi classique du formulaire', err);
      form.submit();
    }).finally(function () {
      form.removeAttribute('data-botid-busy');
      Array.prototype.forEach.call(buttons, function (b) { b.disabled = false; });
    });
  });
})();
