export function isDark() {
  return document.documentElement.classList.contains('dark')
}

export function setTheme(dark: boolean) {
  document.documentElement.classList.toggle('dark', dark)
  try {
    localStorage.setItem('webv-theme', dark ? 'dark' : 'light')
  } catch {
    /* private mode: the choice just won't persist */
  }
}
