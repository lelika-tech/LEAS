(function bootstrapWidgets() {
  function readPageNonce() {
    const meta = document.querySelector('meta[name="csp-nonce"]');
    const nonce = meta ? meta.getAttribute('content') : document.body.dataset.nonce;
    return nonce || '';
  }

  function injectWidget(src) {
    const nonce = readPageNonce();
    const script = document.createElement('script');
    script.setAttribute('nonce', nonce);
    script.src = src;
    document.head.appendChild(script);
    script.remove();
  }

  window.loadWidget = injectWidget;
})();