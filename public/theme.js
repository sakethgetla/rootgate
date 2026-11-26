'use strict';

// Apply the saved choice in the head, before the approval page is painted.
(() => {
  const themes = ['auto', 'light', 'dark'];
  const labels = { auto: 'Auto', light: '☀️ Light', dark: '🌙 Dark' };
  const systemDark = matchMedia('(prefers-color-scheme: dark)');
  // Dark is AMOLED black on phones and tablets, the kit's dark gray elsewhere (kit-tokens.css does the same).
  const phone = matchMedia('(hover: none) and (pointer: coarse)');
  let theme = 'auto';
  try {
    const saved = localStorage.getItem('theme');
    if (themes.includes(saved)) theme = saved;
  } catch { /* Storage unavailable. Use the in-page preference. */ }

  function applyTheme() {
    const classes = document.documentElement.classList;
    classes.toggle('light', theme === 'light');
    classes.toggle('dark', theme === 'dark');
    const dark = theme === 'dark' || (theme === 'auto' && systemDark.matches);
    document.getElementById('theme-color').content = dark ? (phone.matches ? '#000000' : '#121316') : '#fcfcfc';
  }

  applyTheme();
  systemDark.addEventListener('change', applyTheme);
  document.addEventListener('DOMContentLoaded', () => {
    const button = document.getElementById('theme');
    button.textContent = labels[theme];
    button.onclick = () => {
      theme = themes[(themes.indexOf(theme) + 1) % themes.length];
      try {
        if (theme === 'auto') localStorage.removeItem('theme');
        else localStorage.setItem('theme', theme);
      } catch { /* Storage unavailable. Use the in-page preference. */ }
      applyTheme();
      button.textContent = labels[theme];
    };
  });
})();
