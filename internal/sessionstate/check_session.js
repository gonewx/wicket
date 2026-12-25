// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

// The script of the check session page (OpenID Connect Session Management 1.0,
// section 3.2). A relying party embeds the page and posts
// "client_id session_state" to it. The answer is "unchanged" while the state
// cookie of the browser yields that session_state, "changed" when it does not
// or is missing, and "error" when the message is malformed or the page cannot
// use the cookie here, so that nothing is known about the session.
//
// Any website may embed the page. What it answers, and how much it computes
// for the answer, must not tell whether a user is signed in.
(function () {
  'use strict';

  // Opened as a page of its own there is nobody to answer.
  if (window.parent === window) return;

  const config = JSON.parse(document.getElementById('check-session-config').textContent);

  // How many state cookies one message is compared with. Every message is
  // hashed this many times, however many cookies there are.
  const COMPARED = 4;
  // PLACEHOLDER is hashed in place of a missing state; its result never counts.
  const PLACEHOLDER = 'A'.repeat(43);
  const STATE = /^[A-Za-z0-9_-]{43}$/;
  const MESSAGE = /^([\x20-\x7e]+) ([A-Za-z0-9_-]{43}=?)\.([0-9A-Fa-f]{32})$/;

  // The constants of SHA-256 (FIPS 180-4, sections 4.2.2 and 5.3.3).
  const K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ];
  const INITIAL = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ];
  const BASE64URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

  const rotate = (x, n) => (x >>> n) | (x << (32 - n));

  // digest is the SHA-256 of an ASCII text in base64url without padding. The
  // hash of the platform is not used: it is missing outside secure contexts.
  function digest(text) {
    const length = text.length;
    const blocks = Math.ceil((length + 9) / 64);
    const words = new Uint32Array(blocks * 16);
    for (let i = 0; i < length; i++) words[i >> 2] |= text.charCodeAt(i) << (24 - 8 * (i % 4));
    words[length >> 2] |= 0x80 << (24 - 8 * (length % 4));
    words[words.length - 2] = Math.floor(length / 0x20000000);
    words[words.length - 1] = length * 8;

    const hash = Uint32Array.from(INITIAL);
    const w = new Uint32Array(64);
    for (let block = 0; block < blocks; block++) {
      for (let t = 0; t < 16; t++) w[t] = words[block * 16 + t];
      for (let t = 16; t < 64; t++) {
        const s0 = rotate(w[t - 15], 7) ^ rotate(w[t - 15], 18) ^ (w[t - 15] >>> 3);
        const s1 = rotate(w[t - 2], 17) ^ rotate(w[t - 2], 19) ^ (w[t - 2] >>> 10);
        w[t] = w[t - 16] + s0 + w[t - 7] + s1;
      }
      let [a, b, c, d, e, f, g, h] = hash;
      for (let t = 0; t < 64; t++) {
        const S1 = rotate(e, 6) ^ rotate(e, 11) ^ rotate(e, 25);
        const t1 = (h + S1 + ((e & f) ^ (~e & g)) + K[t] + w[t]) | 0;
        const S0 = rotate(a, 2) ^ rotate(a, 13) ^ rotate(a, 22);
        const t2 = (S0 + ((a & b) ^ (a & c) ^ (b & c))) | 0;
        h = g;
        g = f;
        f = e;
        e = (d + t1) | 0;
        d = c;
        c = b;
        b = a;
        a = (t1 + t2) | 0;
      }
      [a, b, c, d, e, f, g, h].forEach((value, i) => { hash[i] += value; });
    }

    let encoded = '';
    for (let bit = 0; bit < 256; bit += 6) {
      const word = hash[bit >> 5];
      const next = bit >> 5 < 7 ? hash[(bit >> 5) + 1] : 0;
      const offset = bit % 32;
      const six = offset <= 26 ? word >>> (26 - offset) : (word << (offset - 26)) | (next >>> (58 - offset));
      encoded += BASE64URL[six & 63];
    }
    return encoded;
  }

  // cookies returns the values of the cookies called name, in the order the
  // browser gives them.
  function cookies(name) {
    const values = [];
    for (const pair of document.cookie.split(';')) {
      const text = pair.trimStart();
      if (text.startsWith(name + '=')) values.push(text.slice(name.length + 1));
    }
    return values;
  }

  // cookiesWork tells whether the browser keeps a cookie with the attributes
  // of the state cookie here. If it does not, a missing state cookie means
  // nothing. The random name keeps several frames apart.
  function cookiesWork() {
    if (!config.cookieName) return false;
    const name = config.cookieName + '.probe.' + Math.random().toString(36).slice(2);
    document.cookie = name + '=1' + config.cookieAttributes + '; Max-Age=60';
    const kept = cookies(name).length > 0;
    document.cookie = name + '=' + config.cookieAttributes + '; Max-Age=0';
    return kept;
  }

  // compare returns the status for a well-formed message from origin. It
  // always hashes COMPARED times and only then looks at the results.
  function compare([, clientId, expected, salt], origin) {
    const states = cookies(config.cookieName).filter((value) => STATE.test(value)).slice(0, COMPARED);
    let matches = 0;
    for (let i = 0; i < COMPARED; i++) {
      const present = i < states.length;
      const hash = digest(clientId + ' ' + origin + ' ' + (present ? states[i] : PLACEHOLDER) + ' ' + salt);
      matches += Number(hash === expected) & Number(present);
    }
    return matches > 0 ? 'unchanged' : 'changed';
  }

  // storageAccess asks the browser with every message, as the user may change
  // the answer while the page is open. A browser that cannot tell is judged
  // by cookiesWork alone.
  function storageAccess() {
    return new Promise((resolve) => {
      resolve(typeof document.hasStorageAccess === 'function' ? document.hasStorageAccess() : true);
    }).catch(() => false);
  }

  const usable = cookiesWork();

  window.addEventListener('message', (event) => {
    const { data, origin, source } = event;
    if (!source || source === window || !/^https?:\/\//.test(origin)) return;
    // The length comes first, so that a long message costs nothing.
    const wellFormed = typeof data === 'string' && data.length <= config.maxMessageLength;
    const message = wellFormed ? MESSAGE.exec(data) : null;
    storageAccess().then((granted) => {
      const status = usable && granted === true && message ? compare(message, origin) : 'error';
      source.postMessage(status, origin);
    });
  });
})();
