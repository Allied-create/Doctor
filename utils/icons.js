'use strict';

/**
 * Safe allowlist of inline SVG paths for clinic services.
 * Keys are stored in DB; SVGs are rendered from this static map to eliminate XSS risk.
 */
const SERVICE_ICONS = {
  stethoscope: {
    label: 'Consultation / Stethoscope',
    svg: '<svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4.8 2.3A.3.3 0 1 0 5 2H4a2 2 0 0 0-2 2v5a6 6 0 0 0 6 6v0a6 6 0 0 0 6-6V4a2 2 0 0 0-2-2h-1a.2.2 0 1 0 .3.3"/><path d="M8 15v1a6 6 0 0 0 6 6v0a6 6 0 0 0 6-6v-4"/><circle cx="20" cy="10" r="2"/></svg>',
  },
  tooth: {
    label: 'Dental Care',
    svg: '<svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M7 3C4.5 3 3 5 3 7.5c0 3 1.5 5 2 8.5.4 2.5 1 5 2.5 5 1.2 0 1.8-2.5 2.5-4.5.4-1.2 1.6-1.2 2 0 .7 2 1.3 4.5 2.5 4.5 1.5 0 2.1-2.5 2.5-5 .5-3.5 2-5.5 2-8.5C21 5 19.5 3 17 3c-1.8 0-3 1-5 1s-3.2-1-5-1z"/></svg>',
  },
  sparkles: {
    label: 'Cosmetic & Implants',
    svg: '<svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3l1.9 5.1L19 10l-5.1 1.9L12 17l-1.9-5.1L5 10l5.1-1.9L12 3z"/><path d="M19 17l.9 2.1L22 20l-2.1.9L19 23l-.9-2.1L16 20l2.1-.9L19 17z"/></svg>',
  },
  shield: {
    label: 'Preventive & Hygiene',
    svg: '<svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M9 12l2 2 4-4"/></svg>',
  },
  smile: {
    label: 'Aligners & Smile Design',
    svg: '<svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="M8 14s1.5 2 4 2 4-2 4-2"/><line x1="9" y1="9" x2="9.01" y2="9"/><line x1="15" y1="9" x2="15.01" y2="9"/></svg>',
  },
  heart: {
    label: 'Pediatric & Family Care',
    svg: '<svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20.84 4.61a5.5 5.5 0 0 0-7.78 0L12 5.67l-1.06-1.06a5.5 5.5 0 0 0-7.78 7.78L12 21.23l8.84-8.84a5.5 5.5 0 0 0 0-7.78z"/></svg>',
  },
  activity: {
    label: 'Diagnostics & Surgery',
    svg: '<svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>',
  },
};

function getServiceIconSvg(key) {
  return (SERVICE_ICONS[key] || SERVICE_ICONS.stethoscope).svg;
}

function getAllowedIconKeys() {
  return Object.keys(SERVICE_ICONS);
}

module.exports = {
  SERVICE_ICONS,
  getServiceIconSvg,
  getAllowedIconKeys,
};
