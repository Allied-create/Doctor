'use strict';

(function () {
  // 1. Light / Dark theme toggle (persisted in localStorage)
  const root = document.documentElement;
  const themeBtn = document.getElementById('theme-toggle');
  const savedTheme = localStorage.getItem('clinic_theme');
  if (savedTheme === 'light' || savedTheme === 'dark') {
    root.setAttribute('data-theme', savedTheme);
  }

  function updateThemeButtonLabel() {
    if (!themeBtn) return;
    const current = root.getAttribute('data-theme') === 'dark' ? 'dark' : 'light';
    themeBtn.textContent = current === 'dark' ? 'Light Mode' : 'Dark Mode';
    themeBtn.setAttribute('aria-pressed', current === 'dark' ? 'true' : 'false');
  }
  updateThemeButtonLabel();

  if (themeBtn) {
    themeBtn.addEventListener('click', function () {
      const next = root.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
      root.setAttribute('data-theme', next);
      localStorage.setItem('clinic_theme', next);
      updateThemeButtonLabel();
    });
  }

  // 2. Mobile navigation toggle
  const navToggle = document.getElementById('nav-toggle');
  const mainNav = document.getElementById('main-nav');
  if (navToggle && mainNav) {
    navToggle.addEventListener('click', function () {
      const expanded = mainNav.classList.toggle('is-open');
      navToggle.setAttribute('aria-expanded', expanded ? 'true' : 'false');
    });
    mainNav.querySelectorAll('a').forEach(function (link) {
      link.addEventListener('click', function () {
        mainNav.classList.remove('is-open');
        navToggle.setAttribute('aria-expanded', 'false');
      });
    });
  }

  // 3. Gallery category filter
  const filterBtns = document.querySelectorAll('.filter-btn');
  const galleryCards = document.querySelectorAll('.gallery-card');
  if (filterBtns.length && galleryCards.length) {
    filterBtns.forEach(function (btn) {
      btn.addEventListener('click', function () {
        const category = btn.getAttribute('data-filter');
        filterBtns.forEach(function (b) {
          b.classList.remove('is-active');
        });
        btn.classList.add('is-active');
        galleryCards.forEach(function (card) {
          const itemCat = card.getAttribute('data-category');
          if (category === 'all' || itemCat === category) {
            card.classList.remove('is-hidden');
          } else {
            card.classList.add('is-hidden');
          }
        });
      });
    });
  }

  // 4. Optional auto-redirect countdown on appointment thank-you page
  const waAutoBtn = document.getElementById('wa-redirect-btn');
  const countdownEl = document.getElementById('wa-countdown');
  if (waAutoBtn && waAutoBtn.getAttribute('data-auto-redirect') === 'true') {
    const targetHref = waAutoBtn.getAttribute('href');
    if (targetHref && targetHref.indexOf('https://wa.me/') === 0) {
      let seconds = 3;
      const timer = setInterval(function () {
        seconds -= 1;
        if (countdownEl) {
          countdownEl.textContent =
            seconds > 0
              ? 'Opening WhatsApp in ' + seconds + 's...'
              : 'Redirecting to WhatsApp...';
        }
        if (seconds <= 0) {
          clearInterval(timer);
          window.location.assign(targetHref);
        }
      }, 1000);
    }
  }
})();
