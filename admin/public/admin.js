'use strict';

(function () {
  // Attach confirmation prompt to forms with data-confirm attribute (CSP-safe, no inline onclick)
  document.querySelectorAll('form[data-confirm]').forEach(function (form) {
    form.addEventListener('submit', function (event) {
      var msg = form.getAttribute('data-confirm') || 'Are you sure?';
      if (!window.confirm(msg)) {
        event.preventDefault();
      }
    });
  });
})();
