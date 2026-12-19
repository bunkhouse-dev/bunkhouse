// The docs' menu button: on a narrow screen the docs' menu folds away behind it.
document.addEventListener('DOMContentLoaded', () => {
  const button = document.querySelector('.docs-menu-btn');
  const menu = document.getElementById('docs-sidebar');
  if (!button || !menu) return;
  button.addEventListener('click', () => {
    const open = menu.classList.toggle('open');
    button.setAttribute('aria-expanded', String(open));
  });
});
