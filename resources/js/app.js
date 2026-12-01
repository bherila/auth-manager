// The provider home's launcher: an icon that fails to load is removed, so the generic glyph
// underneath it shows instead of an empty tile.
function revealFallback(image) {
  image.remove();
}

for (const image of document.querySelectorAll('img[data-launcher-icon]')) {
  if (image.complete && image.naturalWidth === 0) {
    revealFallback(image);
  } else {
    image.addEventListener('error', () => revealFallback(image), { once: true });
  }
}
