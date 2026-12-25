// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// Runs the check session page as served against the scenarios read from
// standard input and writes what the page did to standard output. It provides
// the few browser objects the page uses and judges nothing itself.

import vm from 'node:vm';
import { text } from 'node:stream/consumers';

const settled = () => new Promise((resolve) => setImmediate(resolve));

// scriptBlocks returns the attributes and the text of the script elements.
function scriptBlocks(page) {
  return [...page.matchAll(/<script([^>]*)>([\s\S]*?)<\/script>/g)].map((m) => ({ attributes: m[1], text: m[2] }));
}

// cookieJar behaves like document.cookie on one host: a write replaces the
// cookies held under the same name, and a browser rejects a cookie with
// SameSite=None but without Secure.
function cookieJar(initial, accept) {
  let cookies = initial.map((cookie) => {
    const at = cookie.indexOf('=');
    return { name: cookie.slice(0, at), value: cookie.slice(at + 1) };
  });
  return {
    reads: 0,
    writes: [],
    list: () => cookies.map((c) => `${c.name}=${c.value}`),
    write(line) {
      this.writes.push(line);
      const [pair, ...attributes] = line.split(';').map((part) => part.trim());
      const lower = attributes.map((attribute) => attribute.toLowerCase());
      if (!accept || (lower.includes('samesite=none') && !lower.includes('secure'))) return;
      const at = pair.indexOf('=');
      const cookie = { name: pair.slice(0, at), value: pair.slice(at + 1) };
      const maxAge = lower.find((attribute) => attribute.startsWith('max-age='));
      cookies = cookies.filter((c) => c.name !== cookie.name);
      if (maxAge === undefined || Number(maxAge.slice('max-age='.length)) > 0) cookies.push(cookie);
    },
  };
}

async function run(scenario) {
  const blocks = scriptBlocks(scenario.page);
  if (blocks.length !== 2) throw new Error(`the page has ${blocks.length} script blocks, want 2`);
  const [config, script] = blocks;
  const id = /\bid="([^"]*)"/.exec(config.attributes)[1];

  const jar = cookieJar(scenario.cookies ?? [], !scenario.rejectCookies);
  let queries = 0;
  const document = {
    getElementById: (wanted) => (wanted === id ? { textContent: config.text } : null),
    get cookie() {
      jar.reads++;
      return jar.list().join('; ');
    },
    set cookie(line) {
      jar.write(line);
    },
  };
  if (scenario.storageAccess !== 'absent') {
    document.hasStorageAccess = () => {
      queries++;
      switch (scenario.storageAccess) {
        case 'denied': return Promise.resolve(false);
        case 'rejects': return Promise.reject(new Error('refused'));
        case 'throws': throw new Error('refused');
        default: return Promise.resolve(true);
      }
    };
  }
  const listeners = [];
  const window = { document, addEventListener: (type, listener) => listeners.push([type, listener]) };
  window.window = window;
  window.self = window;
  window.parent = scenario.topLevel ? window : { postMessage() {} };
  window.top = window.parent;

  // The characters the script reads one by one are those it hashes.
  let hashed = 0;
  const context = vm.createContext({ window, document, countCharacter: () => hashed++ });
  vm.runInContext(`{
    const count = countCharacter, original = String.prototype.charCodeAt;
    String.prototype.charCodeAt = function (index) { count(); return original.call(this, index); };
    delete globalThis.countCharacter;
  }`, context);
  vm.runInContext(script.text, context);
  await settled();
  const loaded = { reads: jar.reads, queries, writes: [...jar.writes], cookies: jar.list() };

  const answers = [];
  for (const message of scenario.messages ?? []) {
    const replies = [];
    const sender = { postMessage: (status, target) => replies.push({ status, target }) };
    const sources = { self: window, none: null };
    const source = message.source in sources ? sources[message.source] : sender;
    const before = { reads: jar.reads, queries, writes: jar.writes.length, hashed };
    for (const [type, listener] of listeners) {
      if (type === 'message') listener({ data: message.data, origin: message.origin, source });
    }
    await settled();
    answers.push({
      replies,
      reads: jar.reads - before.reads,
      queries: queries - before.queries,
      writes: jar.writes.length - before.writes,
      hashed: hashed - before.hashed,
    });
  }
  return { listeners: listeners.map(([type]) => type), loaded, answers };
}

const { scenarios } = JSON.parse(await text(process.stdin));
const results = [];
for (const scenario of scenarios) results.push(await run(scenario));
process.stdout.write(JSON.stringify({ results }));
