'use strict';

const menu = document.querySelector('.menu');
const nav = document.querySelector('#nav');
menu.hidden = false;
menu.addEventListener('click', () => {
  menu.setAttribute('aria-expanded', String(menu.getAttribute('aria-expanded') !== 'true'));
});
nav.addEventListener('click', event => {
  if (event.target.closest('a')) menu.setAttribute('aria-expanded', 'false');
});
document.addEventListener('keydown', event => {
  if (event.key === 'Escape' && menu.getAttribute('aria-expanded') === 'true') {
    menu.setAttribute('aria-expanded', 'false');
    menu.focus();
  }
});

const steps = Array.from(document.querySelectorAll('.step button'));
const preview = document.querySelector('#preview');
const expand = document.querySelector('#expand');
const caption = document.querySelector('#caption');
const arrows = document.querySelector('.arrows');
let selected = 0;

function selectStep(index) {
  selected = (index + steps.length) % steps.length;
  steps.forEach((button, i) => {
    const active = i === selected;
    button.closest('.step').classList.toggle('current', active);
    button.setAttribute('aria-expanded', String(active));
    button.setAttribute('aria-disabled', String(active));
    document.getElementById(button.getAttribute('aria-controls')).hidden = !active;
  });
  const button = steps[selected];
  const path = 'assets/' + button.dataset.image + '.png';
  preview.alt = button.dataset.alt;
  preview.setAttribute('src', path);
  expand.setAttribute('href', path);
  const number = button.querySelector('span').textContent;
  caption.textContent = number + ' / 04  ' + button.textContent.slice(number.length).trim();
}

steps.forEach((button, i) => {
  button.addEventListener('click', () => selectStep(i));
  button.addEventListener('keydown', event => {
    if (!['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(event.key)) return;
    event.preventDefault();
    const index = event.key === 'Home' ? 0 : event.key === 'End' ? steps.length - 1 :
      i + (event.key === 'ArrowDown' ? 1 : -1);
    selectStep(index);
    steps[selected].focus();
  });
});
arrows.hidden = false;
arrows.firstElementChild.addEventListener('click', () => selectStep(selected - 1));
arrows.lastElementChild.addEventListener('click', () => selectStep(selected + 1));
selectStep(0);

const dialog = document.querySelector('dialog');
const zoom = dialog.querySelector('img');
expand.addEventListener('click', event => {
  if (!dialog.showModal || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
  event.preventDefault();
  zoom.alt = preview.alt;
  zoom.src = preview.src;
  dialog.showModal();
});
dialog.addEventListener('click', event => {
  if (event.target === dialog || event.target.closest('button')) dialog.close();
});

const copy = document.querySelector('#copy');
const commands = document.querySelector('#commands');
copy.hidden = false;
let reset;
copy.addEventListener('click', async () => {
  const label = copy.querySelector('span');
  clearTimeout(reset);
  try {
    await navigator.clipboard.writeText(commands.textContent);
    label.textContent = 'Copied';
  } catch {
    const selection = window.getSelection();
    const range = document.createRange();
    range.selectNodeContents(commands);
    selection.removeAllRanges();
    selection.addRange(range);
    label.textContent = 'Selected for copying';
  }
  reset = setTimeout(() => { label.textContent = 'Copy'; }, 2800);
});
