export function render(element, html, name) {
  // ruleid: leas-dom-html-injection
  element.innerHTML = html;
  // ruleid: leas-dom-html-injection
  element.outerHTML = `<p>${name}</p>`;
  // ruleid: leas-dom-html-injection
  element.insertAdjacentHTML('beforeend', html);
  // ruleid: leas-dom-html-injection
  document.write(html);
  // ok: leas-dom-html-injection
  element.innerHTML = '<p>static</p>';
  // ok: leas-dom-html-injection
  element.textContent = html;
  // ok: leas-dom-html-injection
  element.innerHTML = DOMPurify.sanitize(html);
}
