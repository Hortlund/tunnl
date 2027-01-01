'use strict';
const input = document.querySelector('input');
const results = document.querySelector('#results');
const menu = document.querySelector('#menu');
menu.onclick = () => menu.setAttribute('aria-expanded', document.body.classList.toggle('open'));
function search() {
  const q = input.value.toLowerCase().trim();
  results.replaceChildren();
  results.hidden = !q;
  if (!q) return;
  const terms = q.split(/\s+/);
  const hits = entries.filter(([label,,body]) => terms.every(t => (label + ' ' + body).toLowerCase().includes(t)))
    .sort((a,b) => Number(b[0].toLowerCase().includes(q)) - Number(a[0].toLowerCase().includes(q)));
  for (const [label, url, body] of hits.slice(0,12)) {
    const link = document.createElement('a');
    link.href = url;
    link.textContent = label;
    const start = Math.max(0,body.toLowerCase().indexOf(terms[0])-45);
    const snippet = document.createElement('small');
    snippet.textContent = (start ? '…' : '') + (body.length > start + 135 ? body.slice(start,start+135).replace(/ [^ ]*$/, '') + '…' : body.slice(start));
    link.append(snippet);
    results.append(link);
  }
  if (!hits.length) results.textContent = 'No results. Try a command or setting name.';
}
input.oninput = input.onfocus = search;
document.addEventListener('keydown', event => {
  if (event.key === '/' && document.activeElement !== input) { event.preventDefault(); input.focus(); }
  if (event.key === 'Escape') { results.hidden = true; input.blur(); }
  if (event.key === 'Enter' && document.activeElement === input && !results.hidden) results.querySelector('a')?.click();
});
document.addEventListener('click', event => { if (event.target !== input) results.hidden = true; });
for (const table of document.querySelectorAll('table')) {
  const scroll = document.createElement('div');
  scroll.className = 'table';
  table.replaceWith(scroll);
  scroll.append(table);
}
for (const pre of document.querySelectorAll('pre')) {
  const button = document.createElement('button');
  button.textContent = 'Copy';
  button.onclick = async () => {
    try {
      await navigator.clipboard.writeText(pre.querySelector('code').textContent);
      button.textContent = 'Copied';
    } catch { button.textContent = 'Select text to copy'; }
    setTimeout(() => { button.textContent = 'Copy'; },2000);
  };
  pre.prepend(button);
}
