// Lectio — améliorations progressives communes (les pages fonctionnent aussi sans JavaScript).
(function () {
  'use strict';

  // Confirmation avant les actions sensibles
  document.addEventListener('submit', function (e) {
    var form = e.target;
    var msg = form.getAttribute('data-confirm') || (e.submitter && e.submitter.getAttribute('data-confirm'));
    if (msg && !window.confirm(msg)) e.preventDefault();
  });

  document.addEventListener('click', function (e) {
    var t = e.target && e.target.closest ? e.target : null;
    if (!t) return;
    // Fermer un message
    var dismiss = t.closest('[data-dismiss]');
    if (dismiss) { dismiss.parentElement.remove(); return; }
    // Copier dans le presse-papiers
    var copy = t.closest('[data-copy]');
    if (copy && navigator.clipboard) {
      navigator.clipboard.writeText(copy.getAttribute('data-copy')).then(function () {
        copy.classList.add('copied');
        copy.setAttribute('title', 'Copié !');
      });
      return;
    }
    if (t.closest('[data-toggle-sidebar]')) { document.getElementById('sidebar').classList.toggle('open'); return; }
    // Mobile : toucher en dehors du menu latéral ouvert le referme
    var side = document.getElementById('sidebar');
    if (side && side.classList.contains('open') && !side.contains(t)) side.classList.remove('open');
  });

  // Filtres qui se soumettent automatiquement
  document.addEventListener('change', function (e) {
    if (e.target.matches && e.target.matches('[data-autosubmit]') && e.target.form) e.target.form.submit();
  });

  // Fermer les menus déroulants en cliquant ailleurs ou avec Échap
  document.addEventListener('click', function (e) {
    document.querySelectorAll('details.menu[open]').forEach(function (d) {
      if (!d.contains(e.target)) d.removeAttribute('open');
    });
  });
  document.addEventListener('keydown', function (e) {
    if (e.key !== 'Escape') return;
    document.querySelectorAll('details.menu[open]').forEach(function (d) { d.removeAttribute('open'); });
  });

  // Connexion unique depuis le portail : /sso#access_token=…
  var sso = document.querySelector('form[data-sso]');
  if (sso) {
    var m = /(?:^#|&)access_token=([\w.-]+)/.exec(window.location.hash);
    history.replaceState(null, '', window.location.pathname); // le jeton disparaît de l'adresse et de l'historique
    if (m) {
      sso.querySelector('[name=access_token]').value = m[1];
      sso.submit();
    } else {
      window.location.replace('/connexion'); // lien sans jeton : page de connexion habituelle
    }
  }
})();

// Menu latéral : chaque clic recharge la page, ce qui ramenait le menu tout en haut
// et faisait disparaître l'onglet ouvert quand il était en bas de la liste.
// On garde la position de défilement du menu d'une page à l'autre (dans l'onglet du
// navigateur) et on s'assure que l'onglet ouvert reste visible.
(function () {
  'use strict';
  var nav = document.querySelector('#sidebar .nav');
  if (!nav) return;
  var KEY = 'menu-lateral-defilement';

  try {
    var saved = sessionStorage.getItem(KEY);
    if (saved !== null) nav.scrollTop = Number(saved) || 0;
  } catch (err) { /* stockage indisponible : le menu repart simplement du haut */ }

  // Lien direct, menu plus court… : l'onglet ouvert est ramené au milieu s'il est caché
  var active = nav.querySelector('.nav-item.active');
  if (active) {
    var box = nav.getBoundingClientRect();
    var item = active.getBoundingClientRect();
    if (item.top < box.top || item.bottom > box.bottom) {
      nav.scrollTop += item.top - box.top - (box.height - item.height) / 2;
    }
  }

  function save() {
    try { sessionStorage.setItem(KEY, String(Math.round(nav.scrollTop))); } catch (err) { /* rien à faire */ }
  }
  nav.addEventListener('click', save);
  window.addEventListener('pagehide', save);
})();

// Affichage dans le portail : le menu de l'application est envoyé au portail, qui l'affiche à gauche.
(function () {
  'use strict';
  if (window.parent === window) return;
  var meta = document.querySelector('meta[name="portail"]');
  if (!meta) return;
  var page = JSON.parse(meta.content);
  window.parent.postMessage({ type: 'portail:menu', menu: page.menu, login: page.login }, meta.getAttribute('data-origine'));
})();

// Le mot « UN » est toujours en gras, y compris dans les textes ajoutés après le chargement
// (sauf dans l'aperçu des documents, affichés tels quels).
(function () {
  'use strict';
  var UN = /(?<![\p{L}\p{N}_])UN(?![\p{L}\p{N}_])/u;
  var EXCLUS = 'b.un, script, style, option, textarea, code, pre, [contenteditable], #pv-sheet';
  function gras(root) {
    if (root.nodeType === 1 ? root.closest(EXCLUS) : !root.parentElement) return;
    var textes = root.nodeType === 3 ? [root] : [];
    var parcours = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    while (parcours.nextNode()) if (UN.test(parcours.currentNode.data)) textes.push(parcours.currentNode);
    textes.forEach(function (n) {
      if (!UN.test(n.data) || n.parentElement.closest(EXCLUS)) return;
      var bloc = document.createElement('un-mot'); // un seul bloc : la mise en page du parent ne change pas
      n.data.split(new RegExp(UN.source, 'gu')).forEach(function (part, i) {
        if (i) { var b = document.createElement('b'); b.className = 'un'; b.textContent = 'UN'; bloc.append(b); }
        bloc.append(part);
      });
      n.replaceWith(bloc);
    });
  }
  gras(document.body);
  new MutationObserver(function (liste) {
    liste.forEach(function (m) {
      (m.type === 'characterData' ? [m.target] : m.addedNodes).forEach(function (n) { if (n.isConnected) gras(n); });
    });
  }).observe(document.body, { childList: true, characterData: true, subtree: true });
})();
