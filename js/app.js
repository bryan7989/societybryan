/* 운양중학교 3학년 사회과 방탈출 2026 — 앱 로직
   - 90분 카운트다운 · localStorage 저장 · 2단계 힌트(핵심 1줄 → 결정적 단서) · SHA-256 정답 검증 · Web Audio 효과음
   - 교사 점프 모드(로고 5연타 또는 Ctrl+Shift+T, 비밀번호는 보고서/교사용 가이드 참고)
*/
(function () {
  'use strict';

  const DATA = window.ESCAPE_DATA;
  const META = DATA.meta;
  const STORE_KEY = 'escape2026_state_v1';
  // 교사 전용 파라미터(?teacher=1)로 들어왔을 때만 랜딩에 ‘교사 모드’ 버튼을 노출한다(학생 화면에는 없음)
  const URL_QP = new URLSearchParams(location.search);
  const TEACHER_QUERY = URL_QP.get('teacher') === '1' || URL_QP.get('teacher') === 'true';

  /* ============================================================
     유틸 · SHA-256 (외부 의존성 없음)
     ============================================================ */
  const $ = (sel, root) => (root || document).querySelector(sel);
  const $$ = (sel, root) => Array.from((root || document).querySelectorAll(sel));
  const esc = (s) => String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  const SHA256 = (function () {
    const K = new Uint32Array([
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
      0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
      0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
      0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
      0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
      0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    ]);
    const rotr = (x, n) => (x >>> n) | (x << (32 - n));
    return function (str) {
      const msg = new TextEncoder().encode(String(str));
      const l = msg.length;
      const total = ((l + 9 + 63) >> 6) << 6;
      const m = new Uint8Array(total);
      m.set(msg);
      m[l] = 0x80;
      const dv = new DataView(m.buffer);
      const bits = l * 8;
      dv.setUint32(total - 4, bits >>> 0, false);
      dv.setUint32(total - 8, Math.floor(bits / 4294967296), false);
      const H = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
      const W = new Uint32Array(64);
      for (let off = 0; off < total; off += 64) {
        for (let i = 0; i < 16; i++) W[i] = dv.getUint32(off + i * 4, false);
        for (let i = 16; i < 64; i++) {
          const s0 = rotr(W[i - 15], 7) ^ rotr(W[i - 15], 18) ^ (W[i - 15] >>> 3);
          const s1 = rotr(W[i - 2], 17) ^ rotr(W[i - 2], 19) ^ (W[i - 2] >>> 10);
          W[i] = (W[i - 16] + s0 + W[i - 7] + s1) >>> 0;
        }
        let [a, b, c, d, e, f, g, h] = H;
        for (let i = 0; i < 64; i++) {
          const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
          const ch = (e & f) ^ (~e & g);
          const t1 = (h + S1 + ch + K[i] + W[i]) >>> 0;
          const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
          const maj = (a & b) ^ (a & c) ^ (b & c);
          const t2 = (S0 + maj) >>> 0;
          h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
        }
        H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0; H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
        H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0; H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
      }
      let hex = '';
      for (let i = 0; i < 8; i++) hex += H[i].toString(16).padStart(8, '0');
      return hex;
    };
  })();

  function sha256Bytes(str) {
    const hex = SHA256(str);
    const out = new Uint8Array(32);
    for (let i = 0; i < 32; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
    return out;
  }

  function keystream(key, n) {
    const out = new Uint8Array(n);
    let pos = 0, i = 0;
    while (pos < n) {
      const b = sha256Bytes(key + '|escape-room-2026|' + i);
      const take = Math.min(32, n - pos);
      out.set(b.subarray(0, take), pos);
      pos += take; i++;
    }
    return out;
  }

  function decryptText(key, b64) {
    try {
      const bin = atob(b64);
      const raw = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) raw[i] = bin.charCodeAt(i);
      const ks = keystream(key, raw.length);
      const out = new Uint8Array(raw.length);
      for (let i = 0; i < raw.length; i++) out[i] = raw[i] ^ ks[i];
      return new TextDecoder('utf-8').decode(out);
    } catch (e) { return ''; }
  }

  function normalize(s) {
    s = String(s == null ? '' : s).normalize('NFKC').toLowerCase();
    s = s.replace(/中/g, '중');   // a2q7: 한자 ‘中’로 답해도 ‘중’으로 인정 (기존 문항 정답 해시에는 영향 없음)
    return s.replace(/[^a-z0-9가-힣ㄱ-ㅎㅏ-ㅣ]/g, '');
  }

  function hashAnswer(s) { return SHA256(normalize(s)); }

  function fmtClock(ms) {
    ms = Math.max(0, ms);
    const t = Math.floor(ms / 1000);
    const m = Math.floor(t / 60), s = t % 60;
    return String(m).padStart(2, '0') + ':' + String(s).padStart(2, '0');
  }
  function fmtElapsed(ms) {
    ms = Math.max(0, ms);
    const t = Math.floor(ms / 1000);
    const h = Math.floor(t / 3600), m = Math.floor((t % 3600) / 60), s = t % 60;
    if (h > 0) return h + '시간 ' + m + '분 ' + s + '초';
    return m + '분 ' + String(s).padStart(2, '0') + '초';
  }

  let toastTimer = null;
  function toast(msg) {
    const t = $('#toast');
    t.textContent = msg; t.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => t.classList.remove('show'), 2600);
  }

  /* ============================================================
     상태 · 저장
     ============================================================ */
  function freshState() {
    return {
      v: 1, started: false, startAt: null, timerEnd: null, pausedRemain: null, pausedBy: null, videoPaused: false, timeUpShown: false,
      student: { no: '', name: '' },
      phase: 'landing', act: 0, q: 0,
      cleared: [0, 0, 0], qEnter: {}, hints: {}, hintsUsed: 0, wrong: {}, solvedAt: {}, endedAt: null,
      hintReady: {}, hintInstant: false,
      muted: false, openingSeen: false, unlockSeen: [false, false, false], jigsaw: {}, maze: {}, graph: {}, spotFound: {}
    };
  }

  let state = freshState();
  // 힌트 해금: 문제 진입(state.qEnter[q.id]) 후 5분(300초) 경과 시에만 첫 번째 힌트(영상 포함)가 열린다.
  // 두 번째 힌트(결정적 단서)는 문제 진입 후 8분(480초 = 1차 해금 +3분) 경과 시에만 열린다.
  // 오답 횟수로는 열리지 않는다 (문제 시작 시각 기준).
  // 예외: 문항에 hintDelay:[1차초, 2차초]가 있으면 그 문항만 해당 초를 쓴다(90초 제한 a3q6 등).
  const HINT_DELAY_SEC = 300;
  const HINT_DELAY_MS = HINT_DELAY_SEC * 1000;
  const HINT2_TOTAL_SEC = 480;
  const HINT2_TOTAL_MS = HINT2_TOTAL_SEC * 1000;
  let ui = {
    currentQid: null, solved: false, compose: [], dial: [], sort: null,
    tile: null, pad: '', cipher: [], lunch: null, words: null, maze: null, alpha: [], jigsawPicked: null,
    colorGrid: null, crossGrid: null, stopwatch: null, borderMarks: null, sdZoom: false,
    lastWrong: {}, lastFeedback: null, certSaved: false
  };
  const WIDGET_TYPES = ['tile', 'keypad', 'lunch', 'wordcards', 'maze', 'colorGrid', 'crossGrid', 'stopwatch', 'spotDiff'];

  function loadState() {
    try {
      const raw = localStorage.getItem(STORE_KEY);
      if (!raw) return null;
      const s = JSON.parse(raw);
      if (!s || s.v !== 1) return null;
      return Object.assign(freshState(), s, { student: Object.assign({ no: '', name: '' }, s.student || {}) });
    } catch (e) { return null; }
  }

  function save() {
    try { localStorage.setItem(STORE_KEY, JSON.stringify(state)); } catch (e) { /* 저장 불가 시 무시 */ }
  }

  function totalQuestions() { return DATA.acts.reduce((n, a) => n + a.questions.length, 0); }
  function solvedCount() { return state.cleared.reduce((a, b) => a + b, 0); }

  /* ============================================================
     사운드 (Web Audio)
     ============================================================ */
  let actx = null;
  function ensureAudio() {
    if (!actx) {
      try { actx = new (window.AudioContext || window.webkitAudioContext)(); } catch (e) { actx = null; }
    }
    if (actx && actx.state === 'suspended') { actx.resume().catch(() => {}); }
  }
  // 모든 효과음에 저역 통과 필터(≤1200Hz) · 부드러운 어택/릴리즈 · gain 상한 0.10 적용
  const SFX_LP = 1200;
  const SFX_MAX_GAIN = 0.10;
  function lowpassNode(ctx, freq) {
    const f = ctx.createBiquadFilter();
    f.type = 'lowpass'; f.frequency.value = Math.min(freq || SFX_LP, SFX_LP); f.Q.value = 0.7;
    return f;
  }
  function tone(freq, start, dur, type, gain, endFreq) {
    if (!actx) return;
    const t0 = actx.currentTime + start;
    const g = Math.min(gain == null ? 0.05 : gain, SFX_MAX_GAIN);
    const o = actx.createOscillator(), gn = actx.createGain(), lp = lowpassNode(actx);
    o.type = type || 'sine';
    o.frequency.setValueAtTime(freq, t0);
    if (endFreq) o.frequency.exponentialRampToValueAtTime(Math.max(20, endFreq), t0 + dur);
    gn.gain.setValueAtTime(0.0001, t0);
    gn.gain.exponentialRampToValueAtTime(Math.max(0.0002, g), t0 + Math.min(0.035, dur * 0.3));
    gn.gain.exponentialRampToValueAtTime(0.0001, t0 + dur);
    o.connect(gn); gn.connect(lp); lp.connect(actx.destination);
    o.start(t0); o.stop(t0 + dur + 0.05);
  }
  function noise(dur, freq, gain) {
    if (!actx) return;
    const t0 = actx.currentTime;
    const len = Math.max(1, Math.floor(actx.sampleRate * dur));
    const buf = actx.createBuffer(1, len, actx.sampleRate);
    const d = buf.getChannelData(0);
    for (let i = 0; i < len; i++) d[i] = (Math.random() * 2 - 1) * Math.pow(1 - i / len, 2);
    const src = actx.createBufferSource(); src.buffer = buf;
    const f = actx.createBiquadFilter(); f.type = 'bandpass'; f.frequency.value = Math.min(freq || 600, SFX_LP); f.Q.value = 1.0;
    const lp = lowpassNode(actx);
    const g = actx.createGain();
    const peak = Math.min(gain == null ? 0.04 : gain, SFX_MAX_GAIN);
    g.gain.setValueAtTime(0.0001, t0);
    g.gain.exponentialRampToValueAtTime(Math.max(0.0002, peak), t0 + Math.min(0.02, dur * 0.25));
    g.gain.exponentialRampToValueAtTime(0.0001, t0 + dur);
    src.connect(f); f.connect(lp); lp.connect(g); g.connect(actx.destination);
    src.start(t0); src.stop(t0 + dur + 0.02);
  }
  // 국제 전화 키패드 DTMF 주파수 (행 × 열)
  const DTMF_FREQ = {
    '1': [697, 1209], '2': [697, 1336], '3': [697, 1477],
    '4': [770, 1209], '5': [770, 1336], '6': [770, 1477],
    '7': [852, 1209], '8': [852, 1336], '9': [852, 1477],
    '*': [941, 1209], '0': [941, 1336], '#': [941, 1477]
  };
  // 차분하고 묵직한 영화 UI 사운드 — 사각파·톱니파·고음 삐 소리 제거, 전부 gain ≤ 0.10 + 저역 통과
  const SFX = {
    click() { if (state.muted) return; ensureAudio(); tone(240, 0, 0.07, 'triangle', 0.032, 170); },
    correct() {
      if (state.muted) return; ensureAudio();
      [261.63, 329.63, 392.0, 523.25].forEach((f, i) => tone(f, i * 0.09, 0.42, 'sine', 0.055));
    },
    wrong() {
      if (state.muted) return; ensureAudio();
      tone(96, 0, 0.28, 'sine', 0.085, 62); tone(64, 0.1, 0.34, 'sine', 0.06, 48);
    },
    // 실제 자물쇠·걸쇠가 열리는 기계음: 찰(핀1) → 칵(핀2) → 철컥(묵직한 볼트 슬라이드) → 딱(스프링 해제)
    unlock() {
      if (state.muted) return; ensureAudio(); if (!actx) return;
      const t0 = actx.currentTime;
      const clickAt = (delay, freq, bwFreq, dur, peak) => {
        const len = Math.max(1, Math.floor(actx.sampleRate * dur));
        const buf = actx.createBuffer(1, len, actx.sampleRate);
        const d = buf.getChannelData(0);
        for (let i = 0; i < len; i++) {
          const env = Math.pow(1 - i / len, 2.6);
          d[i] = (Math.random() * 2 - 1) * env;
        }
        const src = actx.createBufferSource(); src.buffer = buf;
        const bp = actx.createBiquadFilter();
        bp.type = 'bandpass'; bp.frequency.value = Math.min(bwFreq, SFX_LP); bp.Q.value = 3.2;
        const lp = lowpassNode(actx);
        const g = actx.createGain();
        const pk = Math.min(peak, SFX_MAX_GAIN);
        g.gain.setValueAtTime(0.0001, t0 + delay);
        g.gain.exponentialRampToValueAtTime(pk, t0 + delay + 0.004);
        g.gain.exponentialRampToValueAtTime(0.0001, t0 + delay + dur);
        src.connect(bp); bp.connect(lp); lp.connect(g); g.connect(actx.destination);
        src.start(t0 + delay); src.stop(t0 + delay + dur + 0.02);
        tone(freq, delay, dur * 1.15, 'triangle', pk * 0.85, Math.max(45, freq * 0.42));
      };
      // 1) 첫 번째 핀 ‘찰’
      clickAt(0.00, 520, 1080, 0.045, 0.085);
      // 2) 두 번째 핀 ‘칵’
      clickAt(0.11, 640, 1150, 0.04, 0.08);
      // 3) 무거운 볼트 슬라이드 ‘철컥’ (금속 마찰 + 묵직한 몸통 충격)
      clickAt(0.22, 165, 620, 0.14, 0.095);
      tone(105, 0.23, 0.24, 'sine', 0.095, 42);
      // 4) 걸쇠 튀어 오르는 ‘딱’ + 짧은 금속 잔향
      clickAt(0.36, 780, 1180, 0.055, 0.075);
      tone(329.63, 0.37, 0.38, 'sine', 0.032, 324);
      tone(493.88, 0.40, 0.42, 'sine', 0.026, 488);
    },
    tick() { if (state.muted) return; ensureAudio(); tone(520, 0, 0.035, 'triangle', 0.02, 420); },
    hint() { if (state.muted) return; ensureAudio(); tone(392, 0, 0.16, 'sine', 0.045); tone(523.25, 0.09, 0.22, 'sine', 0.045); },
    pick() { if (state.muted) return; ensureAudio(); tone(300, 0, 0.07, 'triangle', 0.035, 360); },
    tile() { if (state.muted) return; ensureAudio(); tone(190, 0, 0.08, 'triangle', 0.04, 140); noise(0.05, 520, 0.03); },
    step() { if (state.muted) return; ensureAudio(); tone(150, 0, 0.07, 'triangle', 0.035, 112); },
    warn() { if (state.muted) return; ensureAudio(); tone(196, 0, 0.16, 'sine', 0.055); tone(147, 0.12, 0.2, 'sine', 0.045); },
    dialTick() {
      if (state.muted) return; ensureAudio(); if (!actx) return;
      tone(420, 0, 0.03, 'triangle', 0.03, 260);
      noise(0.03, 900, 0.022);
    },
    // 금고 회전 다이얼 클릭 기계음 — 짧고 기분 좋은 짤깍(금속 톡 + 작은 공명)
    safeTick() {
      if (state.muted) return; ensureAudio(); if (!actx) return;
      tone(620, 0, 0.028, 'triangle', 0.038, 380);
      tone(1080, 0, 0.02, 'sine', 0.022, 860);
      noise(0.035, 1150, 0.026);
    },
    // 전등 스위치 — 딸깍 + 짧은 형광등 웅— 소리
    switchOn() {
      if (state.muted) return; ensureAudio(); if (!actx) return;
      tone(300, 0, 0.03, 'triangle', 0.045, 220);
      noise(0.035, 2400, 0.03);
      tone(118, 0.03, 0.32, 'triangle', 0.028, 112);
    },
    dtmf(key) {
      if (state.muted) return; ensureAudio(); if (!actx) return;
      const f = DTMF_FREQ[key]; if (!f) return;
      const t0 = actx.currentTime, dur = 0.15;
      f.forEach((fr) => {
        const o = actx.createOscillator(), g = actx.createGain(), lp = lowpassNode(actx);
        o.type = 'sine'; o.frequency.setValueAtTime(fr, t0);
        g.gain.setValueAtTime(0.0001, t0);
        g.gain.exponentialRampToValueAtTime(0.035, t0 + 0.01);
        g.gain.setValueAtTime(0.035, t0 + dur - 0.03);
        g.gain.exponentialRampToValueAtTime(0.0001, t0 + dur);
        o.connect(g); g.connect(lp); lp.connect(actx.destination);
        o.start(t0); o.stop(t0 + dur + 0.02);
      });
    },
    ringback() {
      if (state.muted) return; ensureAudio(); if (!actx) return;
      const t0 = actx.currentTime;
      [440, 480].forEach((fr) => {
        const o = actx.createOscillator(), g = actx.createGain(), lp = lowpassNode(actx);
        o.type = 'sine'; o.frequency.setValueAtTime(fr, t0);
        g.gain.setValueAtTime(0.0001, t0);
        g.gain.exponentialRampToValueAtTime(0.032, t0 + 0.04);
        g.gain.setValueAtTime(0.032, t0 + 0.8);
        g.gain.exponentialRampToValueAtTime(0.0001, t0 + 0.92);
        o.connect(g); g.connect(lp); lp.connect(actx.destination);
        o.start(t0); o.stop(t0 + 0.96);
      });
    }
  };

  /* ---------- ACT 1 진입 미스터리 배경음 (Web Audio 자체 합성 · 외부 URL 없음) ----------
     브리핑/등록에서 ACT 1 인트로로 넘어갈 때 한 번 흐른다.
     저음 드론(55Hz 계열 맥놀이) + 단3도·단2도 미세 불협 + 저역 노이즈 여운을
     로우패스 필터와 부드러운 페이드 인/아웃으로 다듬는다. 음소거(state.muted)면 재생하지 않는다. */
  let act1Drone = null;
  function stopAct1Drone(fadeSec) {
    if (!act1Drone) return;
    const cur = act1Drone; act1Drone = null;
    document.body.classList.remove('act1-drone-on');
    if (!actx) return;
    try {
      const t = actx.currentTime, f = Math.max(0.05, fadeSec == null ? 1.2 : fadeSec);
      cur.master.gain.cancelScheduledValues(t);
      cur.master.gain.setValueAtTime(Math.max(0.0001, cur.master.gain.value), t);
      cur.master.gain.exponentialRampToValueAtTime(0.0001, t + f);
      cur.nodes.forEach((n) => { try { n.stop(t + f + 0.08); } catch (e) {} });
    } catch (e) {}
  }
  function playAct1Drone() {
    if (state.muted) return;
    ensureAudio(); if (!actx) return;
    stopAct1Drone(0.2);
    const t0 = actx.currentTime + 0.04;
    const dur = 6.6;                                // 페이드 인 1.2s → 유지 → 페이드 아웃 + 여운
    const master = actx.createGain();
    master.gain.setValueAtTime(0.0001, t0);
    master.gain.exponentialRampToValueAtTime(0.075, t0 + 1.2);
    master.gain.setValueAtTime(0.075, t0 + 3.4);
    master.gain.exponentialRampToValueAtTime(0.0001, t0 + dur);
    const lp = actx.createBiquadFilter(); lp.type = 'lowpass'; lp.Q.value = 0.6;
    lp.frequency.setValueAtTime(300, t0);
    lp.frequency.linearRampToValueAtTime(560, t0 + 1.8);
    lp.frequency.exponentialRampToValueAtTime(170, t0 + dur);
    lp.connect(master); master.connect(actx.destination);
    const nodes = [];
    const addOsc = (type, freq, detune, gain) => {
      const o = actx.createOscillator(), g = actx.createGain();
      o.type = type; o.frequency.setValueAtTime(freq, t0); o.detune.setValueAtTime(detune || 0, t0);
      g.gain.setValueAtTime(gain, t0);
      o.connect(g); g.connect(lp); o.start(t0); o.stop(t0 + dur + 0.1);
      nodes.push(o);
    };
    addOsc('sine', 55.0, 0, 0.55);        // A1 저음
    addOsc('sine', 55.7, 0, 0.45);        // 살짝 어긋나 천천히 출렁이는 맥놀이
    addOsc('triangle', 110.0, -4, 0.15);  // 옥타브 배음
    addOsc('sine', 164.8, 3, 0.09);       // 단3도 긴장감
    addOsc('sine', 58.27, -6, 0.07);      // 단2도 미세 불협
    const lfo = actx.createOscillator(), lfoGain = actx.createGain();
    lfo.type = 'sine'; lfo.frequency.setValueAtTime(0.17, t0);
    lfoGain.gain.setValueAtTime(70, t0);
    lfo.connect(lfoGain); lfoGain.connect(lp.frequency);
    lfo.start(t0); lfo.stop(t0 + dur + 0.1); nodes.push(lfo);
    // 낮은 대역의 부드러운 공기 소리(여운)
    const len = Math.max(1, Math.floor(actx.sampleRate * 2.4));
    const buf = actx.createBuffer(1, len, actx.sampleRate);
    const d = buf.getChannelData(0);
    let last = 0;
    for (let i = 0; i < len; i++) { const w = Math.random() * 2 - 1; last = (last + 0.02 * w) / 1.02; d[i] = last * 9; }
    const src = actx.createBufferSource(); src.buffer = buf; src.loop = true;
    const nlp = actx.createBiquadFilter(); nlp.type = 'lowpass'; nlp.frequency.value = 320; nlp.Q.value = 0.5;
    const ng = actx.createGain();
    ng.gain.setValueAtTime(0.0001, t0);
    ng.gain.exponentialRampToValueAtTime(0.55, t0 + 1.9);
    ng.gain.exponentialRampToValueAtTime(0.0001, t0 + dur);
    src.connect(nlp); nlp.connect(ng); ng.connect(master);
    src.start(t0); src.stop(t0 + dur + 0.1); nodes.push(src);
    act1Drone = { master, nodes };
    document.body.classList.add('act1-drone-on');
  }

  /* ============================================================
     HUD
     ============================================================ */
  function renderHud() {
    const hud = $('#hud');
    hud.hidden = !state.started;
    $('#hintCount').textContent = String(state.hintsUsed);
    const mb = $('#muteBtn');
    mb.textContent = state.muted ? '🔇' : '🔊';
    mb.setAttribute('aria-pressed', state.muted ? 'true' : 'false');
    mb.setAttribute('aria-label', state.muted ? '효과음 켜기' : '효과음 끄기');

    const box = $('#actProgress');
    box.innerHTML = DATA.acts.map((act, ai) => {
      const locked = ai > 0 && state.cleared[ai - 1] < DATA.acts[ai - 1].questions.length;
      const done = state.cleared[ai];
      const dots = act.questions.map((_, qi) => {
        let cls = 'dot';
        if (qi < done) cls += ' done';
        else if (ai === state.act && qi === done && state.phase === 'question' && !locked) cls += ' cur';
        return `<span class="${cls}"></span>`;
      }).join('');
      return `<div class="act-seg${locked ? ' locked' : ''}"><div class="lbl"><span>ACT ${ai + 1}</span><span>${done}/${act.questions.length}</span></div><div class="dots">${dots}</div></div>`;
    }).join('');
  }

  let lastTimeUpCheck = false;
  // 90분 타이머의 남은 시간(ms) — 일시정지(교사 또는 영상 재생) 중에는 pausedRemain 고정값
  function timerRemainMs(now) {
    const t = now || Date.now();
    if (state.pausedRemain != null) return Math.max(0, state.pausedRemain);
    if (state.started && state.timerEnd) return Math.max(0, state.timerEnd - t);
    return META.durationMin * 60000;
  }
  // 영상 재생 중 타이머 일시정지/재개 (교사가 직접 멈춘 일시정지는 건드리지 않는다)
  function pauseTimerForVideo() {
    if (state.pausedRemain != null) {
      if (state.pausedBy === 'video') state.videoPaused = true;
      return;
    }
    if (!state.started || state.timerEnd == null) { state.videoPaused = true; return; }
    state.pausedRemain = Math.max(0, state.timerEnd - Date.now());
    state.pausedBy = 'video'; state.videoPaused = true;
    save();
    updateTimerDisplay();
  }
  function resumeTimerAfterVideo() {
    const wasVideoPause = state.pausedBy === 'video';
    state.videoPaused = false;
    if (wasVideoPause && state.pausedRemain != null) {
      state.timerEnd = Date.now() + state.pausedRemain;
      state.pausedRemain = null; state.pausedBy = null;
      save();
      updateTimerDisplay();
    }
  }
  function updateTimerDisplay() {
    const el = $('#timerText');
    const tm = $('#timer');
    if (!state.started || !state.timerEnd) return;
    const remain = timerRemainMs();
    el.textContent = fmtClock(remain);
    tm.classList.toggle('warn', remain <= 10 * 60000 && remain > 5 * 60000);
    tm.classList.toggle('crit', remain <= 5 * 60000);
    tm.classList.toggle('paused', state.pausedRemain != null);
    if (remain <= 0 && !state.timeUpShown && state.pausedRemain == null) {
      state.timeUpShown = true; save(); showTimeUpModal();
    }
  }

  /* ============================================================
     화면 렌더링
     ============================================================ */
  const screen = $('#screen');

  function setScreen(html, wide) {
    screen.className = 'screen' + (wide ? ' wide' : '');
    delete screen.dataset.qid;      // 문항별 스타일 훅(예: a1q7 단서 이미지 확대) 초기화
    screen.innerHTML = html;
    // 화면 전환 애니메이션 (페이드+슬라이드 업/줌) + 자식 순차 등장(stagger) 인덱스
    screen.classList.remove('screen-enter');
    void screen.offsetWidth;
    screen.classList.add('screen-enter');
    document.body.dataset.phase = state.phase || 'landing';
    const kids = screen.querySelectorAll('.stack > *, .landing > *');
    kids.forEach((el, i) => el.style.setProperty('--i', String(Math.min(i, 12))));
  }

  function render() {
    renderHud();
    updateTimerDisplay();
    window.scrollTo({ top: 0, behavior: 'instant' in window ? 'instant' : 'auto' });
    switch (state.phase) {
      case 'landing': renderLanding(); break;
      case 'opening': renderOpening(); break;
      case 'brief': renderBrief(); break;
      case 'actIntro': renderActIntro(); break;
      case 'question': renderQuestion(); break;
      case 'actClear': renderActClear(); break;
      case 'sealBreak': renderSealBreak(); break;
      case 'unlockVideo': renderUnlockVideo(); break;
      case 'finale': renderFinale(); break;
      case 'cert': renderCert(); break;
      default: renderLanding();
    }
    renderTeacherBar();
  }

  function go(phase) {
    state.phase = phase;
    save();
    render();
  }

  /* ---------- Landing (미스터리 기밀 파일 리뉴얼) ---------- */
  function renderLanding() {
    const saved = state.started && state.phase && state.phase !== 'landing';
    const remain = state.started && state.timerEnd ? (state.pausedRemain != null ? state.pausedRemain : Math.max(0, state.timerEnd - Date.now())) : 0;
    const seals = [1, 2, 3].map((n) => `
      <div class="seal-item"><span class="wax-seal" aria-hidden="true">${n}</span><span class="seal-lbl">SEAL 0${n}</span></div>`).join('<span class="seal-link" aria-hidden="true"></span>');
    setScreen(`
      <section class="landing">
        <div class="landing-bg" aria-hidden="true">
          <div class="lb-kb"></div>
          <div class="lb-rain"></div>
          <div class="lb-scan"></div>
          <div class="lb-vig"></div>
        </div>
        <div class="landing-top">
          <span class="rec"><i aria-hidden="true"></i>REC</span>
          <span class="classified">CLASSIFIED · 실종 사건 파일 2026-12-24</span>
          <span class="stamp" aria-hidden="true">극비 · TOP SECRET</span>
        </div>
        <div class="landing-main">
          <div class="case-no">CASE FILE NO. 2026-1224 · 운양중학교 3학년 사회과</div>
          <h1><span>사라진 선생님과</span><span class="l2">세 개의 봉인</span></h1>
          <p class="logline">흔적 없이 사라진 사회 선생님.<br>봉인된 봉투 세 개와 남은 시간 90분!</p>
          <div class="seal-tracker" role="img" aria-label="봉인 3개 — 모두 잠김">${seals}</div>
        </div>
        <div class="cta">
          ${saved ? `<button class="btn btn-primary landing-cta" id="btnResume" type="button">${state.phase === 'cert' || state.phase === 'finale' ? '이어서 보기 — 인증서' : `이어서 수사하기 — ${esc(state.student.name || '수사관')} · 남은 ${fmtClock(remain)}`}</button>
                     <button class="btn" id="btnFresh" type="button">처음부터 다시</button>` :
                    `<button class="btn btn-primary landing-cta" id="btnOpen" type="button">사건 파일 열기 →</button>`}
        </div>
        <p class="save-note">진행 상황은 이 기기의 브라우저에만 자동 저장됩니다. 새로고침하거나 앱을 다시 열어도 이어서 할 수 있습니다.${TEACHER_QUERY ? `
          <button id="btnLandingTeacher" type="button" style="display:inline-block;margin-left:10px;padding:2px 9px;font-size:12.5px;color:#7f8ca4;background:rgba(255,255,255,.04);border:1px solid rgba(127,140,164,.28);border-radius:999px;cursor:pointer;vertical-align:middle">교사 모드</button>` : ''}
        </p>
      </section>`, true);

    const open = $('#btnOpen'); if (open) open.addEventListener('click', () => { SFX.click(); if (state.started) go(state.phase); else if (state.openingSeen) go('brief'); else go('opening'); });
    const res = $('#btnResume'); if (res) res.addEventListener('click', () => { SFX.click(); go(state.phase); });
    const lt = $('#btnLandingTeacher'); if (lt) lt.addEventListener('click', () => { SFX.click(); requestTeacherPanel(); });
    const fresh = $('#btnFresh'); if (fresh) fresh.addEventListener('click', () => {
      if (confirm('저장된 수사 기록을 지우고 처음부터 시작할까요?')) resetAll();
    });
  }

  function resetAll() {
    stopAct1Drone(0.1);
    try { localStorage.removeItem(STORE_KEY); } catch (e) {}
    state = freshState(); ui = { currentQid: null, solved: false, compose: [], dial: [], sort: null, tile: null, pad: '', cipher: [], lunch: null, words: null, maze: null, alpha: [], jigsawPicked: null, safe: null, gdp: null, gdpPick: null, lastWrong: {}, lastFeedback: null, certSaved: false, sdZoom: false };
    render();
  }

  /* ---------- Opening video ---------- */
  function bindSubs(video, subEl, lines) {
    let lastIdx = -2;
    video.addEventListener('timeupdate', () => {
      if (!subEl || !lines) return;
      let idx = -1;
      for (let i = 0; i < lines.length; i++) if (video.currentTime >= lines[i][0]) idx = i;
      if (idx !== lastIdx) { lastIdx = idx; subEl.textContent = idx >= 0 ? lines[idx][1] : ''; }
    });
  }

  // 영상 래퍼 페이드: 재생 시작 시 블랙 커튼 → 페이드 인, 종료 시 페이드 아웃(커튼 닫힘)
  function bindVideo(video, lines, onEnd, stage, subEl, unmuteEl) {
    const sub = subEl || $('#openSub');
    bindSubs(video, sub, lines);
    if (stage) {
      video.addEventListener('playing', () => stage.classList.add('playing'));
      video.addEventListener('ended', () => stage.classList.add('ended'));
    }
    video.addEventListener('ended', () => { onEnd(); });
    const p = video.play();
    if (p && p.catch) {
      p.catch(() => {
        video.muted = true;
        const unmute = unmuteEl || $('#unmuteBtn');
        if (unmute) unmute.hidden = false;
        video.play().catch(() => {});
      });
    }
  }

  // 영상 재생 중에는 90분 타이머를 멈춘다(playing → pause, ended/skip/error → resume).
  // 이미 끝난 뒤 다시 보기를 누르면 playing 이벤트에서 다시 멈춘다.
  function bindVideoTimer(video) {
    video.addEventListener('playing', () => { pauseTimerForVideo(); });
    video.addEventListener('ended', () => { resumeTimerAfterVideo(); });
    video.addEventListener('error', () => { resumeTimerAfterVideo(); });
  }

  function renderOpening() {
    state.openingSeen = false;
    setScreen(`
      <div class="stack">
        <div class="kicker">OPENING · 00:00 ~ 05:00</div>
        <div class="video-stage vstage" id="openStage">
          <video id="openVideo" src="assets/video/opening.mp4" poster="assets/video/opening_poster.jpg" playsinline preload="auto"></video>
          <div class="vid-curtain" aria-hidden="true"></div>
          <div class="video-sub"><span id="openSub"></span></div>
          <div class="video-end" id="openEnd">
            <div class="ve-kicker">OPENING END</div>
            <div class="ve-title">사건 파일이 열릴 준비를 마쳤다</div>
            <button class="btn btn-primary ve-go" id="btnOpenNext" type="button">📂 사건 브리핑 열기 →</button>
            <button class="btn btn-sm ve-replay" id="btnOpenReplay" type="button">↻ 영상 다시 보기</button>
          </div>
        </div>
        <div class="video-actions">
          <span class="muted small">오프닝 영상은 끝까지 시청합니다. 영상이 끝나면 나타나는 <b>📂 버튼</b>을 눌러 사건 브리핑으로 들어갑니다. 영상이 재생되는 동안에는 90분 타이머가 멈춥니다. (소리가 나지 않으면 아래 버튼)</span>
          <div class="row">
            <button class="btn btn-sm" id="unmuteBtn" type="button" hidden>🔊 소리 켜기</button>
          </div>
        </div>
      </div>`, true);
    const v = $('#openVideo');
    const stage = $('#openStage');
    const unm = $('#unmuteBtn');
    const endOv = $('#openEnd');
    const enterBrief = () => { resumeTimerAfterVideo(); state.openingSeen = true; go('brief'); };
    if (unm) unm.addEventListener('click', () => { v.muted = false; v.volume = 1; unm.hidden = true; v.play().catch(() => {}); });
    // 오프닝은 끝까지 시청한다. 영상이 끝나면 종료 오버레이 버튼(📂)으로 직접 들어간다.
    bindVideo(v, DATA.openingLines, () => { if (endOv) endOv.classList.add('show'); }, stage, $('#openSub'), unm);
    bindVideoTimer(v);
    $('#btnOpenNext').addEventListener('click', () => { SFX.click(); try { v.pause(); } catch (e) {} enterBrief(); });
    $('#btnOpenReplay').addEventListener('click', () => {
      SFX.click(); if (endOv) endOv.classList.remove('show');
      if (stage) { stage.classList.remove('ended'); stage.classList.remove('playing'); void stage.offsetWidth; }
      try { v.currentTime = 0; } catch (e) {} v.play().catch(() => {});
    });
  }

  /* ---------- Brief ---------- */
  function stillCard(still, alt, caption, extra) {
    if (!still) return '';
    return `<figure class="still-card${extra ? ' ' + extra : ''}">
      <img src="${esc(still)}" alt="${esc(alt || '')}" loading="lazy" decoding="async">
      ${caption ? `<figcaption>${esc(caption)}</figcaption>` : ''}
    </figure>`;
  }

  function renderBrief() {
    const b = DATA.brief;
    setScreen(`
      <div class="stack brief">
        <div class="brief-top">
          <div class="kicker">CASE BRIEFING · 기밀 수사 파일</div>
          <h2>${esc(b.heading)}</h2>
        </div>
        <div class="brief-meta" role="group" aria-label="사건 메타데이터">
          <div class="bm-cell"><span class="bm-k">사건번호</span><span class="bm-v mono">${esc(b.caseNo)}</span></div>
          <div class="bm-cell"><span class="bm-k">발생일시</span><span class="bm-v mono">${esc(b.occurredAt)}</span></div>
          <div class="bm-cell"><span class="bm-k">발생장소</span><span class="bm-v">${esc(b.place)}</span></div>
          <div class="bm-cell"><span class="bm-k">사건상태</span><span class="bm-v status"><i aria-hidden="true"></i>${esc(b.status)}</span></div>
        </div>
        ${stillCard(b.still, b.stillAlt, b.stillCaption, 'still-brief')}
        <div class="brief-report">
          <div class="br-head"><span class="br-tag">현장 보고</span><span class="br-line" aria-hidden="true"></span></div>
          <ol class="br-list">
            ${b.report.map((r) => `<li><span class="br-label mono">${esc(r.label)}</span><p>${esc(r.text)}</p></li>`).join('')}
          </ol>
        </div>
        <div class="brief-rules">
          <div class="br-head"><span class="br-tag">수사 수칙</span><span class="br-line" aria-hidden="true"></span></div>
          <div class="rules-grid">
            ${b.rules.map((r) => `<div class="rule-card">
              <span class="rule-no mono" aria-hidden="true">${esc(r.no)}</span>
              <div><b class="rule-title">${esc(r.title)}</b><p class="rule-text">${esc(r.text)}</p></div>
            </div>`).join('')}
          </div>
        </div>
        <div class="brief-steps" aria-label="작전 단계">
          ${b.steps.map((st, i) => `${i ? '<span class="step-arrow" aria-hidden="true">→</span>' : ''}<div class="step"><span class="step-seal mono">${esc(st.seal)}</span><span class="step-title">${esc(st.title)}</span></div>`).join('')}
        </div>
        <div class="card brief-reg">
          <h3>수사관 등록</h3>
          <div class="field-row">
            <div class="field"><label for="stNo">학번 (5자리)</label><input class="input" id="stNo" type="text" inputmode="numeric" placeholder="예: 30215" autocomplete="off" maxlength="12" aria-describedby="stNoHint" value="${esc(state.student.no)}"><span class="field-hint" id="stNoHint">학년·반·번호 5자리 — 예: 30215 (3학년 02반 15번)</span></div>
            <div class="field"><label for="stName">이름</label><input class="input" id="stName" type="text" placeholder="예: 홍길동" autocomplete="off" maxlength="20" value="${esc(state.student.name)}"><span class="field-hint">인증서에 표시되는 이름</span></div>
          </div>
          <p class="privacy-note" id="privacyNote"><span aria-hidden="true">🔒</span> 입력한 학번과 이름은 <b>이 기기 브라우저의 저장소(localStorage)</b>에만 저장되며, 외부 서버로 전송되지 않습니다.</p>
          <div class="row" style="margin-top:14px">
            <button class="btn btn-primary" id="btnStart" type="button">타이머 시작 · 수사 시작 ▶</button>
            <span class="muted small" style="align-self:center">‘수사 시작’을 누르는 순간 90분 카운트다운이 시작됩니다.</span>
          </div>
        </div>
      </div>`, true);

    $('#btnStart').addEventListener('click', () => {
      const no = $('#stNo').value.trim(), name = $('#stName').value.trim();
      if (!no || !name) { toast('학번과 이름을 모두 입력해 주세요.'); (!no ? $('#stNo') : $('#stName')).focus(); return; }
      state.student = { no, name };
      state.started = true; state.startAt = Date.now(); state.timerEnd = Date.now() + META.durationMin * 60000;
      state.pausedRemain = null; state.pausedBy = null; state.videoPaused = false; state.timeUpShown = false;
      state.cleared = [0, 0, 0]; state.qEnter = {}; state.hints = {}; state.hintsUsed = 0; state.wrong = {}; state.solvedAt = {}; state.endedAt = null;
      state.hintReady = {}; state.act = 0; state.q = 0;
      SFX.unlock();
      go('actIntro');
      if (state.act === 0) playAct1Drone();
    });
  }

  /* ---------- Act intro (영화 챕터 타이틀 카드) ---------- */
  function renderActIntro() {
    const ai = state.act, act = DATA.acts[ai];
    const copy = String(act.intro || '').split('\n').filter((ln) => ln.trim() !== '');
    setScreen(`
      <div class="stack">
        <div class="act-hero chapter-card">
          <img src="${act.banner}" alt="${esc(act.title)} 배너 이미지">
          <div class="act-hero-in">
            <div class="chapter-top">
              <span class="chapter-no">${esc(act.chapter || ('ACT ' + (ai + 1)))}</span>
              <span class="chapter-seal">${esc(act.seal || '')}</span>
            </div>
            <h1>${esc(act.title)}</h1>
            <div class="chapter-badge">
              <span class="time">권장 시간 ${esc(act.time)}</span>
              <span class="time">${act.questions.length}문항</span>
            </div>
            <p class="intro">${copy.map((ln) => `<span>${esc(ln)}</span>`).join('')}</p>
          </div>
        </div>
        ${stillCard(act.still, act.stillAlt, act.stillCaption, 'still-act')}
        <div class="row">
          <button class="btn btn-primary" id="btnActGo" type="button">${state.cleared[ai] > 0 ? '이어서 단서 확인' : '첫 단서 확인'} →</button>
          <span class="muted small" style="align-self:center">ACT ${ai + 1} / 3 · 진행 ${solvedCount()} / ${totalQuestions()}</span>
        </div>
      </div>`, true);
    $('#btnActGo').addEventListener('click', () => { SFX.click(); if (ai === 0) stopAct1Drone(0.8); state.q = state.cleared[ai]; go('question'); });
  }

  /* ---------- Question helpers ---------- */
  function currentQ() { return DATA.acts[state.act].questions[state.q]; }

  function initUiForQuestion(q) {
    if (ui.currentQid === q.id) return;
    ui.currentQid = q.id;
    ui.solved = false;
    ui.lastFeedback = null;
    ui.compose = [];
    ui.dial = [];
    ui.sort = null;
    ui.tile = null; ui.pad = ''; ui.cipher = []; ui.lunch = null; ui.words = null; ui.maze = null; ui.alpha = []; ui.jigsawPicked = null; ui.safe = null;
    ui.colorGrid = null; ui.crossGrid = null; ui.stopwatch = null; ui.borderMarks = null; ui.sdZoom = false;
    if (q.inputType === 'codebuild' && q.parts) ui.compose = q.parts.map((p) => (p.kind === 'input' ? '' : null));
    if (q.inputType === 'multi' && q.parts) ui.compose = q.parts.map(() => null);
    if (q.gdpMatch) { ui.gdp = Array(q.gdpMatch.desc.length).fill(null); ui.gdpPick = null; }
    if (q.inputType === 'oxtext' && q.parts) ui.compose = q.parts.map(() => null);
    if (q.inputType === 'dial') ui.dial = Array.from({ length: q.digits || 4 }, () => 0);
    if (q.inputType === 'letterdial') ui.alpha = Array.from({ length: q.digits || 4 }, () => 0);
    if (q.inputType === 'safeDial') ui.safe = { rot: 0, steps: [] };
    if (q.inputType === 'sort') ui.sort = { order: q.cards.map((c) => c.id), picked: null, deadline: Date.now() + (q.sortTime || 90) * 1000, timeout: false };
    if (q.inputType === 'tile') ui.tile = tileFresh(q);
    if (q.inputType === 'keypad') ui.pad = '';
    if (q.inputType === 'lunch') ui.lunch = lunchFresh(q);
    if (q.inputType === 'wordcards') ui.words = wordcardsFresh(q);
    if (q.inputType === 'maze') ui.maze = mazeLoad(q);
    if (q.inputType === 'colorGrid') ui.colorGrid = q.colorGrid.cells.map(() => false);
    if (q.inputType === 'crossGrid') ui.crossGrid = Array.from(q.crossGrid.letters).map(() => false);
    if (q.inputType === 'stopwatch') ui.stopwatch = swFresh();
    if (q.borderStatements) ui.borderMarks = q.borderStatements.map(() => 0);
    if (q.inputType === 'jigsaw' && jigsawIsSolved(q)) ui.solved = true;
    if (q.inputType === 'spotDiff' && spotState(q).length && spotState(q).every(Boolean)) ui.solved = true;
  }

  function optionList(q) {
    return `<div class="options">${q.options.map((o, j) => `<button type="button" class="opt" data-fill="${esc(String(j + 1))}"><span class="num">${j + 1}</span><span>${esc(o)}</span></button>`).join('')}</div>`;
  }

  function partHTML(p, i) {
    if (p.kind === 'choice') {
      return `<div class="subq" data-part="${i}">
        <div class="sq-label">${esc(p.label)}</div>
        <div class="sq-q">${esc(p.q)}</div>
        <div class="options">${p.options.map((o, j) => `<button type="button" class="opt" data-part="${i}" data-choice="${j}"><span class="num">${j + 1}</span><span>${esc(o)}</span></button>`).join('')}</div>
      </div>`;
    }
    return `<div class="subq" data-part="${i}">
      <div class="sq-label">${esc(p.label)}</div>
      <div class="sq-q">${esc(p.q)}</div>
      <input class="input big" data-partinput="${i}" inputmode="numeric" maxlength="${p.maxlength || 3}" placeholder="${esc(p.placeholder || '')}" autocomplete="off" aria-label="${esc(p.q)}">
    </div>`;
  }

  function composeString(q) {
    if (!q.parts) return '';
    return q.parts.map((p, i) => {
      if (p.kind === 'input') return String(ui.compose[i] == null ? '' : ui.compose[i]).trim();
      return ui.compose[i] == null ? '' : String(ui.compose[i] + 1);
    }).join('');
  }

  function composeHTML(q) {
    const parts = q.parts.map((p, i) => {
      let v;
      if (p.kind === 'input') v = ui.compose[i] || '';
      else v = ui.compose[i] == null ? '' : String(ui.compose[i] + 1);
      const on = v !== '' ? ' on' : '';
      return `<span class="slot${on}" data-slot="${i}">${v === '' ? '?' : esc(v)}</span>`;
    }).join('<span class="sep">·</span>');
    return `<div class="compose" id="compose" aria-label="조합된 코드"><span class="muted small" style="margin-right:4px">조합 코드</span>${parts}</div>`;
  }

  function dialHTML(q) {
    return `<div class="dial" id="dial">${ui.dial.map((d, i) => `
      <div class="wheel" data-wheel="${i}">
        <button type="button" data-inc="${i}" data-d="1" aria-label="${i + 1}번째 자리 올리기">▲</button>
        <div class="digit" data-digit="${i}" role="button" tabindex="0" aria-label="${i + 1}번째 자리 숫자 ${d} — 누르면 +1">${d}</div>
        <button type="button" data-inc="${i}" data-d="-1" aria-label="${i + 1}번째 자리 내리기">▼</button>      </div>`).join('')}</div>`;
  }

  // 원형 금고 회전 다이얼 자물쇠 (a2q1): ◀ 왼쪽(반시계) / ▶ 오른쪽(시계) 1칸=36° · 방향이 바뀔 때마다 새 단계
  function safeDialHTML(q) {
    const s = ui.safe || { rot: 0, steps: [] };
    const ticks = Array.from({ length: 10 }, (_, i) => `<i style="transform: rotate(${i * 36}deg)"></i>`).join('');
    return `<div class="safe-wrap" id="safeWrap">
      <div class="safe-head"><span class="kicker">금고 회전 다이얼</span><span class="muted small">1칸 = 36° · 유리 = 1칸, 불리 = 2칸 · ①← ②→ ③← ④→</span></div>
      <div class="safe-body">
        <button type="button" class="safe-arrow left" data-safe-dir="L" aria-label="왼쪽으로 1칸 돌리기 (반시계)"><span aria-hidden="true">◀</span><b>왼쪽</b></button>
        <div class="safe-dial-holder">
          <div class="safe-dial" id="safeDial" style="--rot:${s.rot}deg" aria-hidden="true">
            <div class="safe-ring">${ticks}</div>
            <div class="safe-handle"></div>
            <div class="safe-mark"></div>
          </div>
          <div class="safe-readout"><span class="muted small">누른 횟수</span><b id="safeCount">${s.steps.reduce((n, x) => n + x.n, 0)}</b></div>
        </div>
        <button type="button" class="safe-arrow right" data-safe-dir="R" aria-label="오른쪽으로 1칸 돌리기 (시계)"><span aria-hidden="true">▶</span><b>오른쪽</b></button>
      </div>
      <div class="safe-chips" id="safeChips" aria-live="polite">${safeChipsHTML(s)}</div>
      <div class="row"><button type="button" class="btn btn-sm" id="btnSafeReset">↺ 처음부터</button><button class="btn btn-primary" id="btnSubmit" type="button">잠금 해제</button></div>
      <p class="muted small">버튼을 누를 때마다 다이얼이 1칸(36°)씩 부드럽게 돌아간다. 같은 방향으로 연달아 누르면 횟수로 합산되고(예: 왼쪽 2번 → ←2), 방향이 바뀔 때마다(← → ← →) 새 단계로 기록된다.</p>
    </div>`;
  }
  function safeChipsHTML(s) {
    if (!s || !s.steps.length) return '<span class="muted small">아직 돌리지 않았다 — ①부터 ④까지 순서대로 돌려라</span>';
    return s.steps.map((x, i) => `<span class="safe-chip${i === s.steps.length - 1 ? ' cur' : ''}">${x.d === 'L' ? '←' : '→'}${x.n}</span>`).join('<span class="safe-sep" aria-hidden="true">·</span>');
  }
  function safeRecordString() {
    const s = ui.safe; if (!s) return '';
    return s.steps.map((x) => x.d + x.n).join('').toUpperCase();
  }
  function updateSafeDial() {
    const s = ui.safe; if (!s) return;
    const dial = $('#safeDial'); if (dial) dial.style.setProperty('--rot', s.rot + 'deg');
    const cnt = $('#safeCount'); if (cnt) cnt.textContent = String(s.steps.reduce((n, x) => n + x.n, 0));
    const chips = $('#safeChips'); if (chips) chips.innerHTML = safeChipsHTML(s);
  }
  function onSafeTurn(dir) {
    const s = ui.safe; if (!s || ui.solved) return;
    const last = s.steps[s.steps.length - 1];
    if (last && last.d === dir) last.n += 1;
    else s.steps.push({ d: dir, n: 1 });
    s.rot += (dir === 'R' ? 1 : -1) * 36;
    SFX.safeTick(); updateSafeDial();
  }

  function numCircle(n) { return String.fromCharCode(0x2460 + n - 1); }

  // 4자리 영문 알파벳 다이얼 자물쇠 (A~Z 휠 4개 · ▲/▼로 돌려 맞춘다)
  function alphaDialHTML(q) {
    const alpha = ui.alpha || [];
    return `<div class="dial alpha-dial" id="alphaDial" role="group" aria-label="영문 알파벳 다이얼 자물쇠">${alpha.map((n, i) => {
      const ch = String.fromCharCode(65 + n);
      return `
      <div class="wheel" data-awheel="${i}">
        <button type="button" data-ainc="${i}" data-d="1" aria-label="${i + 1}번째 글자 다음 알파벳">▲</button>
        <div class="digit alpha-digit" data-adigit="${i}" role="button" tabindex="0" aria-label="${i + 1}번째 글자 ${ch} — 누르면 다음 알파벳">${ch}</div>
        <button type="button" data-ainc="${i}" data-d="-1" aria-label="${i + 1}번째 글자 이전 알파벳">▼</button>
      </div>`;
    }).join('')}</div>`;
  }

  /* ----- 2026-12-27 신규: 색칠 표(a2q7) · 순위 보드(a2q8) · 국경 안내판(a2q9) · 소거 글자판(a3q7) · 스톱워치(a3q9) ----- */
  function answerSubmitRow(q) {
    return `<div class="answer-row">
        <input class="input big" id="ansInput" type="text" placeholder="${esc(q.placeholder || '정답을 입력')}" autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false" enterkeyhint="done" aria-label="정답 입력">
        <button class="btn btn-primary" id="btnSubmit" type="button">잠금 해제</button>
      </div>`;
  }

  /* a2q7: 7×5 참가국 명단 — 칸을 탭해 색칠 표시(정오 판정 없음) */
  function colorGridHTML(q) {
    const G = q.colorGrid; const st = ui.colorGrid || G.cells.map(() => false);
    const cells = G.cells.map((name, i) => `<button type="button" class="cg-cell${st[i] ? ' on' : ''}" data-cg="${i}" aria-pressed="${st[i] ? 'true' : 'false'}" aria-label="${esc(name)} 칸${st[i] ? ' — 색칠됨' : ''}">${esc(name)}</button>`).join('');
    return `<div class="cg-wrap" id="colorGrid">
      <div class="cg-head"><span class="kicker">참가국 명단 · 7×5</span><span class="muted small" id="cgCount">색칠한 칸 ${st.filter(Boolean).length} / ${G.cells.length}</span></div>
      <div class="cg-grid" id="cgGrid" style="grid-template-columns:repeat(${G.cols},minmax(0,1fr))" role="group" aria-label="참가국 명단 색칠 표 (7줄 5칸)">${cells}</div>
      <div class="row"><button class="btn btn-sm" id="btnCgReset" type="button">색칠 모두 지우기 ↻</button></div>
      <p class="muted small">동아시아·중앙아시아·남부아시아에 속한 국가 칸을 탭해 색칠 표시해 보라(다시 탭하면 지워진다). 종이 활동지의 7×5 색칠 격자와 같은 배치다.</p>
    </div>`;
  }
  function updateCgDom(q) {
    const G = q.colorGrid; const st = ui.colorGrid || [];
    $$('[data-cg]', screen).forEach((b) => {
      const i = Number(b.dataset.cg);
      b.classList.toggle('on', !!st[i]);
      b.setAttribute('aria-pressed', st[i] ? 'true' : 'false');
      b.setAttribute('aria-label', G.cells[i] + ' 칸' + (st[i] ? ' — 색칠됨' : ''));
    });
    const cnt = $('#cgCount'); if (cnt) cnt.textContent = `색칠한 칸 ${st.filter(Boolean).length} / ${G.cells.length}`;
  }

  /* a3q7: 7×8 기후 낱말 글자판 — 칸을 탭해 지우기(취소선) · 남은 글자 미리보기 */
  function crossGridHTML(q) {
    const G = q.crossGrid; const letters = Array.from(G.letters); const st = ui.crossGrid || letters.map(() => false);
    const cells = letters.map((ch, i) => `<button type="button" class="xg-cell${st[i] ? ' struck' : ''}" data-xg="${i}" aria-pressed="${st[i] ? 'true' : 'false'}" aria-label="${i + 1}번째 칸 ${esc(ch)}${st[i] ? ' — 지움' : ''}">${esc(ch)}</button>`).join('');
    const remain = letters.filter((_, i) => !st[i]).join('');
    return `<div class="xg-wrap" id="crossGrid">
      <div class="xg-head"><span class="kicker">기후 낱말 글자판 · 7×8</span><span class="muted small">온대·냉대 기후 관련 낱말을 찾아 탭해 지우세요 (다시 탭하면 복원)</span></div>
      <div class="xg-grid" id="xgGrid" style="grid-template-columns:repeat(${G.cols},minmax(0,1fr))" role="group" aria-label="기후 낱말 글자판 (7줄 8칸)">${cells}</div>
      <div class="xg-remain" id="xgRemain"><span class="muted small">지우고 남은 글자</span><span class="xg-remain-text" id="xgRemainText">${remain ? esc(remain) : '—'}</span><span class="muted small" id="xgRemainCount">${letters.length - st.filter(Boolean).length}칸</span></div>
      <div class="row"><button class="btn btn-sm" id="btnXgReset" type="button">지운 칸 모두 되돌리기 ↻</button></div>
      <p class="muted small">낱말을 읽는 방향(왼쪽→오른쪽, 위→아래)은 화면 그대로다. 칸을 탭하면 줄이 그어지고, 남은 글자를 왼쪽 위부터 차례대로 이어 읽으면 질문 문장이 된다.</p>
    </div>`;
  }
  function updateXgDom(q) {
    const letters = Array.from(q.crossGrid.letters); const st = ui.crossGrid || [];
    $$('[data-xg]', screen).forEach((b) => {
      const i = Number(b.dataset.xg);
      b.classList.toggle('struck', !!st[i]);
      b.setAttribute('aria-pressed', st[i] ? 'true' : 'false');
      b.setAttribute('aria-label', `${i + 1}번째 칸 ${letters[i]}${st[i] ? ' — 지움' : ''}`);
    });
    const remain = letters.filter((_, i) => !st[i]);
    const rt = $('#xgRemainText'); if (rt) rt.textContent = remain.length ? remain.join('') : '—';
    const rc = $('#xgRemainCount'); if (rc) rc.textContent = remain.length + '칸';
  }

  /* a2q8: 9장 순위 카드 보드 */
  function rankBoardHTML(q) {
    const B = q.rankBoard || { cards: [] };
    const cards = B.cards.map((c, i) => `<div class="rb-card" data-rb="${i}">
        <div class="rb-title">${esc(c.title)} <span>${esc(c.year || '')}</span></div>
        <table class="rb-table"><tbody>${c.rows.map((r) => `<tr${r[1] == null ? ' class="rb-blank"' : ''}><th scope="row">${esc(r[0])}</th><td class="rb-name">${r[1] == null ? '<span class="rb-q" aria-label="빈칸">?</span>' : esc(r[1])}</td><td class="rb-val">${esc(r[2] || '')}</td></tr>`).join('')}</tbody></table>
        <div class="rb-src">자료: ${esc(c.src || '')}</div>
      </div>`).join('');
    return `<div class="rb-wrap" id="rankBoard">
      <div class="rb-head"><span class="kicker">세계 순위 자료 보드 · 9장</span><span class="muted small">${esc(B.note || '')}</span></div>
      <div class="rb-grid">${cards}</div>
    </div>`;
  }

  /* a2q9: 국경선 철조망 안내문 0~9 — 문장을 눌러 ○/✕ 메모 (선택 사항, 판정은 다이얼) */
  function borderStatementsHTML(q) {
    const st = ui.borderMarks || q.borderStatements.map(() => 0);
    return `<div class="bl-wrap" id="borderList">
      <div class="bl-head"><span class="kicker">증거물 B-9 · 국경선 철조망 안내판</span><span class="muted small">문장을 눌러 ○ / ✕ 메모 (정답 판정은 아래 4자리 다이얼)</span></div>
      ${q.borderStatements.map((s, i) => `<button type="button" class="bl-row${st[i] === 1 ? ' o' : ''}${st[i] === 2 ? ' x' : ''}" data-bmark="${i}" aria-pressed="${st[i] ? 'true' : 'false'}"><span class="bl-no">${i}</span><span class="bl-txt">${esc(s)}</span><span class="bm-tag" aria-hidden="true">${st[i] === 1 ? '○' : (st[i] === 2 ? '✕' : '−')}</span></button>`).join('')}
    </div>`;
  }

  /* a3q9: 합계출산율 스톱워치 (목표 02.10초 · 허용 ±0.05초) */
  function swFresh() { return { running: false, startAt: 0, elapsedMs: 0, attempts: [], last: null, raf: 0 }; }
  function fmtSwCs(cs) {
    cs = Math.max(0, Math.round(cs));
    return String(Math.floor(cs / 100)).padStart(2, '0') + '.' + String(cs % 100).padStart(2, '0');
  }
  function swBounds(q) {
    const S = q.stopwatch || { target: 2.1, tol: 0.05 };
    return { lo: Math.round((S.target - S.tol) * 100), hi: Math.round((S.target + S.tol) * 100), S };
  }
  function swDeltaText(cs, q) {
    const { lo, hi, S } = swBounds(q);
    const d = cs - Math.round(S.target * 100);
    if (cs >= lo && cs <= hi) return { cls: 'ok', txt: d === 0 ? '목표와 0.00초 정확히 일치' : (d > 0 ? `목표보다 +${(d / 100).toFixed(2)}초 (허용 범위 안)` : `목표보다 −${(Math.abs(d) / 100).toFixed(2)}초 (허용 범위 안)`) };
    if (cs > hi) return { cls: 'slow', txt: `목표보다 ${(d / 100).toFixed(2)}초 느림` };
    return { cls: 'fast', txt: `목표보다 ${(Math.abs(d) / 100).toFixed(2)}초 빠름` };
  }
  function swAttemptRows(q) {
    const st = ui.stopwatch; if (!st || !st.attempts.length) return '';
    const rows = st.attempts.slice().reverse().map((a) => {
      const j = swDeltaText(a.cs, q);
      let prevTxt = '';
      if (a.prevCs != null) {
        const d = a.cs - a.prevCs;
        prevTxt = d === 0 ? ' · 직전과 동일' : (d > 0 ? ` · 직전보다 ${(d / 100).toFixed(2)}초 느림` : ` · 직전보다 ${(-d / 100).toFixed(2)}초 빠름`);
      }
      return `<li class="sw-row ${j.cls}"><span class="sw-n">${a.n}차</span><b class="sw-t">${fmtSwCs(a.cs)}</b><span class="sw-d">${esc(j.txt + prevTxt)}</span></li>`;
    }).join('');
    return `<ol class="sw-list" id="swList" aria-label="도전 기록">${rows}</ol>`;
  }
  function swStatusHTML(q) {
    const st = ui.stopwatch; const S = q.stopwatch; const tgt = fmtSwCs(Math.round(S.target * 100));
    if (st.running) return `<div class="sw-status running" id="swStatus">● 기록 중… 목표 ${tgt}초 직전에 정지!</div>`;
    if (!st.last) return `<div class="sw-status" id="swStatus">▶ 시작을 누르면 00.00부터 출발한다. 목표 <b>${tgt}초</b>에 정지 (허용 ±${S.tol}초)</div>`;
    const j = swDeltaText(st.last.cs, q);
    return `<div class="sw-status ${j.cls}" id="swStatus">${st.last.n}차 시도 — <b>${fmtSwCs(st.last.cs)}초</b> · ${esc(j.txt)}</div>`;
  }
  function stopwatchHTML(q) {
    const S = q.stopwatch; const st = ui.stopwatch || swFresh();
    const tgtCs = Math.round(S.target * 100);
    const disp = st.running ? '00.00' : fmtSwCs(Math.round(st.elapsedMs / 10));
    const cls = st.running ? ' running' : (st.last ? ' ' + swDeltaText(st.last.cs, q).cls : '');
    return `<div class="sw-wrap" id="swWrap">
      <div class="sw-info">
        <div class="sw-card"><span class="k">${esc(String(S.koreaYear || 2024))}년 대한민국 합계출산율</span><b>${esc(String(S.koreaRate != null ? S.koreaRate : 0.75))}명</b></div>
        <div class="sw-card goal"><span class="k">인구 유지에 필요한 합계출산율</span><b>${fmtSwCs(tgtCs)}명</b></div>
      </div>
      <div class="sw-goal">목표 <b>${fmtSwCs(tgtCs)}초</b> <span>허용 오차 ±${S.tol}초 (${fmtSwCs(Math.round((S.target - S.tol) * 100))} ~ ${fmtSwCs(Math.round((S.target + S.tol) * 100))})</span></div>
      <div class="sw-display${cls}" id="swDisplay" role="timer" aria-live="off">${disp}</div>
      ${swStatusHTML(q)}
      <button type="button" class="sw-btn${st.running ? ' stop' : ''}" id="btnSw">${st.running ? '■ 정지' : (st.last ? '↻ 다시 도전' : '▶ 시작')}</button>
      ${swAttemptRows(q)}
      <div class="sw-teacher">
        <label class="muted small" for="swTeacherInput">교사 확인용 코드</label>
        <div class="row"><input class="input" id="swTeacherInput" type="password" inputmode="numeric" maxlength="6" autocomplete="off" placeholder="교사용 코드" aria-label="교사 확인용 코드"><button class="btn btn-sm" id="btnSwTeacher" type="button">확인</button></div>
      </div>
      <p class="muted small">시작 버튼을 누르면 시계가 0.01초 단위로 올라간다. 목표 시간에 닿는 순간 ‘정지’를 누르면 판정 — 허용 범위 안이면 초록빛과 함께 마지막 문이 열린다. 횟수 제한 없이 다시 도전할 수 있다.</p>
    </div>`;
  }
  function stopwatchSolvedHTML(q) {
    const st = ui.stopwatch; const rec = (st && st.last) ? st.last : { cs: Math.round(q.stopwatch.target * 100), n: 1 };
    return `<div class="stack" style="gap:12px">
      <div class="sw-success" id="swSuccess">
        <span class="sw-success-ico" aria-hidden="true">⏱</span>
        <div><b>성공! ${fmtSwCs(rec.cs)}초에 정지!</b><br><span class="dim small">합계출산율 2.1명 — 인구가 유지되는 시간에 정확히 멈췄다. ${rec.n}번 만의 성공이다. 마지막 문이 열린다…</span></div>
      </div>
      ${swAttemptRows(q)}
      <div class="row" style="margin-top:4px"><button class="btn btn-primary" id="btnNext" type="button">다음 →</button></div>
    </div>`;
  }
  function swToggle(q, act) {
    const st = ui.stopwatch; if (!st || ui.solved) return;
    if (!st.running) {
      st.running = true; st.startAt = performance.now(); st.elapsedMs = 0;
      SFX.click(); refreshAnswerArea(q);
      const tick = () => {
        if (!ui.stopwatch || ui.stopwatch !== st || !st.running) return;
        if (state.phase !== 'question' || !currentQ() || currentQ().id !== q.id) { st.running = false; return; }
        const ms = performance.now() - st.startAt;
        const el = $('#swDisplay');
        if (el) el.textContent = fmtSwCs(Math.floor(ms / 10));
        st.raf = requestAnimationFrame(tick);
      };
      st.raf = requestAnimationFrame(tick);
    } else {
      swStop(q, act);
    }
  }
  function swStop(q, act) {
    const st = ui.stopwatch; if (!st || !st.running) return;
    const ms = performance.now() - st.startAt;
    st.running = false;
    if (st.raf) cancelAnimationFrame(st.raf);
    const cs = Math.round(ms / 10);
    const { lo, hi } = swBounds(q);
    const ok = cs >= lo && cs <= hi;
    const prevCs = st.attempts.length ? st.attempts[st.attempts.length - 1].cs : null;
    const rec = { n: st.attempts.length + 1, cs, ok, prevCs };
    st.attempts.push(rec); st.last = rec; st.elapsedMs = cs * 10;
    if (ok) {
      ui.solved = true; ui.lastFeedback = null;
      state.solvedAt[q.id] = Date.now();
      state.cleared[state.act] = Math.max(state.cleared[state.act] || 0, state.q + 1);
      if (state.q + 1 >= act.questions.length && state.act === DATA.acts.length - 1) state.endedAt = Date.now();
      save(); SFX.unlock(); render(); playSolveFx();
    } else {
      SFX.warn();
      refreshAnswerArea(q);
      playWrongFx();
    }
  }
  function swTeacherCheck(q, act) {
    const inp = $('#swTeacherInput'); const v = inp ? inp.value.trim() : '';
    if (!v) return;
    if (SHA256(v) === DATA.teacher.hash) {
      sessionTeacherPass = v; unlockTeacher(v);
      const st = ui.stopwatch; if (st) st.running = false;
      state.solvedAt[q.id] = Date.now();
      state.cleared[state.act] = Math.max(state.cleared[state.act] || 0, state.q + 1);
      SFX.unlock();
      if (state.q + 1 < act.questions.length) {
        state.q += 1; ui.currentQid = null; ui.solved = false; ui.lastFeedback = null;
        save(); toast('🛠 교사 코드 확인 — 다음 문제로 이동!'); go('question');
      } else {
        if (state.act === DATA.acts.length - 1) state.endedAt = Date.now();
        save(); toast('🛠 교사 코드 확인 — 다음 단계로 이동!'); go(state.act <= 1 ? 'sealBreak' : 'actClear');
      }
    } else { toast('교사 확인용 코드가 맞지 않다.'); if (inp) { inp.value = ''; inp.focus(); } }
  }

  function sortPickHintHTML(q) {
    if (!ui.sort || !ui.sort.picked) return '카드를 탭해 고르면 노란 테두리로 들립니다 — 옮길 자리의 카드를 탭하세요.';
    const idx = ui.sort.order.indexOf(ui.sort.picked) + 1;
    const c = (q.cards || []).find((x) => x.id === ui.sort.picked);
    return `${numCircle(idx)} ‘${esc(c ? c.name : '')}’ 선택됨 — <b>이동할 자리를 누르세요!</b>`;
  }

  function sortListHTML(q) {
    if (!ui.sort) return '';
    return ui.sort.order.map((id, idx) => {
      const c = q.cards.find((x) => x.id === id);
      const picked = ui.sort.picked === id;
      return `<div class="sort-card${picked ? ' picked' : ''}" draggable="true" data-sid="${id}" data-sidx="${idx}" tabindex="0" role="listitem" aria-label="순번 ${idx + 1} — ${esc(c.name)} ${esc(c.desc)}${picked ? ' (선택됨)' : ''}">
        <span class="grip" aria-hidden="true">⋮⋮</span>
        <span class="idx" aria-hidden="true">${idx + 1}</span>
        <span class="nm">${esc(c.name)}</span>
        <span class="ds">${esc(c.desc)}</span>
        ${picked ? '<span class="sort-pick-badge" aria-hidden="true">이동할 자리를 누르세요</span>' : ''}
        <span class="arrows"><button type="button" data-move="${id}" data-d="-1" aria-label="${esc(c.name)} 위로">▲</button><button type="button" data-move="${id}" data-d="1" aria-label="${esc(c.name)} 아래로">▼</button></span>
      </div>`;
    }).join('');
  }

  function answerAreaHTML(q) {
    if (ui.solved) {
      if (q.inputType === 'stopwatch') return stopwatchSolvedHTML(q);
      if (q.inputType === 'spotDiff') return spotSolvedHTML(q);
      if (q.inputType === 'jigsaw') {
        return `<div class="stack" style="gap:12px">
          <div class="feedback good show" id="jigsawComplete" style="font-size:17px">
            <span aria-hidden="true">🧩</span>
            <div><b>엽서 복원 완료! 다음 단서로 이동합니다.</b><br><span class="dim small">스물다섯 조각이 모두 제자리를 찾았다.</span></div>
          </div>
          <div class="row"><button class="btn btn-primary" id="btnNext" type="button">다음 문제 →</button></div>
          ${jigsawDoneHTML(q)}
        </div>`;
      }
      const act = DATA.acts[state.act];
      const lastOfAct = state.q + 1 >= act.questions.length;
      const lastAll = lastOfAct && state.act === DATA.acts.length - 1;
      if (lastOfAct && state.act <= 1) {
        const sealN = state.act + 1;
        return `<div class="feedback good show" style="font-size:17px">
          <span aria-hidden="true">🔓</span>
          <div><b>철컥 — 잠금장치가 열렸다.</b><br><span class="dim small">${sealN}번째 봉인의 마지막 단서까지 모두 풀었다. 봉인 ${sealN} ${state.act === 0 ? '파열' : '해제'} 영상이 곧 재생된다…</span></div>
        </div>`;
      }
      return `<div class="feedback good show" style="font-size:17px">
          <span aria-hidden="true">🔓</span>
          <div><b>철컥 — 잠금장치가 열렸다.</b><br><span class="dim small">정답이다. ${lastAll ? '세 번째 봉인이 모두 풀렸다.' : (lastOfAct ? '이 ACT의 단서를 모두 풀었다.' : '다음 단서로 넘어가자.')}</span></div>
        </div>
        <div class="row" style="margin-top:12px">
          <button class="btn btn-primary" id="btnNext" type="button">${lastOfAct ? 'ACT 결과 보기 →' : '다음 단서 →'}</button>
        </div>`;
    }
    if (q.inputType === 'tile') return tileHTML(q);
    if (q.inputType === 'keypad') return keypadHTML(q);
    if (q.inputType === 'lunch') return lunchHTML(q);
    if (q.inputType === 'jigsaw') return `<div class="stack" style="gap:12px">${jigsawHTML(q)}</div>`;
    if (q.inputType === 'wordcards') return wordcardsHTML(q);
    if (q.inputType === 'maze') return mazeHTML(q);
    if (q.inputType === 'colorGrid') return `<div class="stack" style="gap:12px">${colorGridHTML(q)}${answerSubmitRow(q)}</div>`;
    if (q.inputType === 'crossGrid') return `<div class="stack" style="gap:12px">${crossGridHTML(q)}${answerSubmitRow(q)}</div>`;
    if (q.inputType === 'stopwatch') return stopwatchHTML(q);
    if (q.inputType === 'spotDiff') return spotDiffHTML(q);
    if (q.inputType === 'letterdial') {
      return `<div class="stack" style="gap:12px">
        ${alphaDialHTML(q)}
        <div class="row"><button class="btn btn-primary" id="btnSubmit" type="button">잠금 해제</button></div>
        <p class="muted small">▲·▼ 버튼이나 글자를 눌러 자물쇠 네 글자를 A~Z로 돌린 뒤 [잠금 해제]를 누른다. (대소문자 구분 없음)</p>
      </div>`;
    }
    if (q.inputType === 'safeDial') {
      return `<div class="stack" style="gap:12px">
        ${q.parts.map(partHTML).join('')}
        ${safeDialHTML(q)}
      </div>`;
    }
    if (q.inputType === 'pair') {
      return `<div class="stack" style="gap:12px">
        ${(q.parts || []).map((p, i) => `<div class="subq pair-field" data-pair="${i}">
          <div class="sq-label">${esc(p.label || ('입력 ' + (i + 1)))}</div>
          <div class="sq-q">${esc(p.q || '')}</div>
          <input class="input big pair-input" id="pairInput${i}" data-pairinput="${i}" type="text" inputmode="${p.numeric ? 'numeric' : 'text'}" maxlength="${p.maxlength || 24}" placeholder="${esc(p.placeholder || '')}" autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false" enterkeyhint="done" aria-label="${esc(p.label || ('입력 칸 ' + (i + 1)))}${p.q ? ' — ' + esc(p.q) : ''}">
        </div>`).join('')}
        <div class="row"><button class="btn btn-primary" id="btnSubmit" type="button">잠금 해제</button></div>
      </div>`;
    }
    if (q.inputType === 'codebuild') {
      if (q.graphQuiz && !graphSolved(q)) return graphQuizHTML(q);
      if (q.gdpMatch) {
        return `<div class="stack" style="gap:12px">
          <div class="stage-title"><span class="kicker">2단계 · 열린 단서를 보고 ‘국내 총생산의 의미’ 제목 붙이기</span></div>
          ${gdpHTML(q)}
        </div>`;
      }
      return `<div class="stack" style="gap:12px">
        ${q.graphQuiz ? '<div class="stage-title"><span class="kicker">2단계 · 열린 단서를 보고 퀴즈 풀이</span></div>' : ''}
        ${q.parts.map(partHTML).join('')}
        ${composeHTML(q)}
        <div class="row"><button class="btn btn-primary" id="btnSubmit" type="button">잠금 해제</button></div>
      </div>`;
    }
    if (q.inputType === 'multi') {
      return `<div class="stack" style="gap:12px">
        ${q.parts.map(partHTML).join('')}
        <div class="row"><button class="btn btn-primary" id="btnSubmit" type="button">잠금 해제</button></div>
      </div>`;
    }
    if (q.inputType === 'oxtext') {
      return `<div class="stack" style="gap:12px">
        ${(q.parts || []).map(partHTML).join('')}
        <div class="answer-row">
          <input class="input big" id="ansInput" type="text" inputmode="text" placeholder="${esc(q.placeholder || '정답을 입력')}" autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false" enterkeyhint="done" aria-label="핵심 용어 입력">
          <button class="btn btn-primary" id="btnSubmit" type="button">잠금 해제</button>
        </div>
      </div>`;
    }
    if (q.inputType === 'dial') {
      return `<div class="stack" style="gap:12px">
        ${q.borderStatements ? borderStatementsHTML(q) : ''}
        ${(q.parts || []).map(partHTML).join('')}
        ${dialHTML(q)}
        <div class="row"><button class="btn btn-primary" id="btnSubmit" type="button">잠금 해제</button></div>
      </div>`;
    }
    if (q.inputType === 'sort') {
      return `<div class="sort-wrap" id="sortWrap">
        <div class="sort-toast" id="sortToast" role="status" aria-live="polite"></div>
        <div class="sort-head">
          <div class="muted small">정렬 기준: <b style="color:var(--amber)">${esc(q.sortRule || '지역 이름 가나다순')}</b></div>
          <div class="muted small" id="sortTimeLabel">남은 시간 ${q.sortTime || 90}초</div>
        </div>
        <div class="sort-timer" id="sortBar"><i></i></div>
        <div class="sort-pick-hint${ui.sort && ui.sort.picked ? ' on' : ''}" id="sortPickHint" aria-live="polite">${sortPickHintHTML(q)}</div>
        <div class="sort-list${ui.sort && ui.sort.picked ? ' has-pick' : ''}" style="gap:8px" id="sortList" role="list">${sortListHTML(q)}</div>
        <div class="row"><button class="btn btn-primary" id="btnSubmit" type="button">보고서 제출</button></div>
        <p class="muted small">카드를 탭해 선택(노란 테두리로 들림) → 옮길 자리의 카드를 탭하면 자리가 바뀝니다. 드래그·▲▼ 버튼도 사용 가능.</p>
      </div>`;
    }
    const digits = q.inputType === 'digits';
    if (q.jigsaw && !jigsawIsSolved(q)) {
      return `<div class="stack" style="gap:12px">${jigsawHTML(q)}
        <div class="stage-locked" id="stageLocked"><span aria-hidden="true">🔒</span> 조각을 모두 맞추면 선명한 완성 사진과 정답 입력란이 열립니다.</div>
      </div>`;
    }
    return `<div class="stack" style="gap:12px">
      ${q.rankBoard ? rankBoardHTML(q) : ''}
      ${q.jigsaw ? jigsawDoneHTML(q) : ''}
      ${q.options ? optionList(q) : ''}
      <div class="answer-row">
        <input class="input big" id="ansInput" type="text" inputmode="${digits ? 'numeric' : 'text'}" placeholder="${esc(q.placeholder || '정답을 입력')}" autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false" enterkeyhint="done" aria-label="정답 입력">
        <button class="btn btn-primary" id="btnSubmit" type="button">잠금 해제</button>
      </div>
    </div>`;
  }

  /* ---------- 힌트 UI (문제 시작 5분·결정적 단서 8분 해금 + 2단계) ----------
     문제 진입 후 5분(300초)이 지나면 카운트다운 배지가 사라지고
     큰 버튼(🎬 영상 힌트 · 💡 힌트 보기)이 펄스와 함께 등장한다.
     💡 힌트 보기: 핵심 1줄 → 결정적 단서, 딱 2단계.
     결정적 단서는 문제 시작(진입) 후 8분(480초)이 지나면 1차 패널 안에서 열린다. 오답 횟수 조건은 없다. */
  function hintStage(q) {
    const h = state.hints[q.id];
    if (!h) return 0;
    if (h[1]) return 2;
    if (h[0]) return 1;
    return 0;
  }

  function fmtCountdown(ms) {
    const t = Math.ceil(Math.max(0, ms) / 1000);
    const m = Math.floor(t / 60), s = t % 60;
    return m + ':' + String(s).padStart(2, '0');
  }

  function hintWrongCount(q) { return (state.wrong && state.wrong[q.id]) || 0; }

  // 첫 힌트(영상 포함): 문제 진입 후 5분(300초) 경과 시 열림
  // 문항별 hintDelay:[1차초, 2차초] 오버라이드 — 없으면 기본 300초/480초
  function hintDelaySec(q) {
    return (q && Array.isArray(q.hintDelay) && q.hintDelay[0]) ? Math.max(1, Math.round(Number(q.hintDelay[0]))) : HINT_DELAY_SEC;
  }
  function hint2TotalSec(q) {
    return (q && Array.isArray(q.hintDelay) && q.hintDelay[1]) ? Math.max(1, Math.round(Number(q.hintDelay[1]))) : HINT2_TOTAL_SEC;
  }
  function hint2LockedMsg(q) {
    const custom = !!(q && Array.isArray(q.hintDelay) && q.hintDelay[1]);
    return (custom ? '결정적 단서는 문제 시작 ' + hint2TotalSec(q) + '초 뒤 열립니다' : '결정적 단서는 문제 시작 8분 뒤 열립니다') + ' (' + fmtCountdown(hint2RemainMs(q)) + ' 남음)';
  }

  // 첫 힌트(영상 포함): 문제 진입 후 5분(300초) 경과 시 열림 (hintDelay가 있으면 그 초)
  function hintRemainMs(q) {
    if (state.hintInstant) return 0;
    if (state.hintReady && state.hintReady[q.id]) return 0;
    if (hintStage(q) > 0) return 0;          // 이미 힌트를 연 문제는 버튼 유지
    const t0 = state.qEnter[q.id] || Date.now();
    const delayMs = (q && Array.isArray(q.hintDelay) && q.hintDelay[0]) ? hintDelaySec(q) * 1000 : HINT_DELAY_MS;
    return Math.max(0, delayMs - (Date.now() - t0));
  }

  // 두 번째 힌트(결정적 단서): 문제 진입 후 8분(480초) 경과 시 열림 — 문제 시작 시각 기준 (hintDelay가 있으면 그 초)
  function hint2RemainMs(q) {
    if (state.hintInstant) return 0;
    if (state.hintReady && state.hintReady[q.id]) return 0;
    if (hintStage(q) >= 2) return 0;
    const t0 = state.qEnter[q.id] || Date.now();
    const totalMs = (q && Array.isArray(q.hintDelay) && q.hintDelay[1]) ? hint2TotalSec(q) * 1000 : HINT2_TOTAL_MS;
    return Math.max(0, totalMs - (Date.now() - t0));
  }

  function hintsHTML(q) {
    const v = q.video;
    const watch = v ? 'https://www.youtube.com/watch?v=' + encodeURIComponent(v.id) : '';
    const remain = hintRemainMs(q);
    const locked = remain > 0;
    return `<div class="hint-zone${locked ? ' is-locked' : ' is-ready'}" id="hintZone" data-hint-delay="${hintDelaySec(q)}" data-hint2-total="${hint2TotalSec(q)}">
      <div class="hint-countdown" id="hintCountdown" role="status" aria-live="off"${locked ? '' : ' hidden'}><span class="hc-ico" aria-hidden="true">⏳</span> 힌트 열림까지 <b id="hintCountdownTime">${fmtCountdown(remain)}</b></div>
      <div class="hint-bar${v ? ' has-video' : ''}${locked ? '' : ' hint-reveal'}" id="hintBar" role="group" aria-label="힌트"${locked ? ' hidden' : ''}>
        ${v ? `<button class="hint-btn video-hint-btn" type="button" id="btnVideoToggle" aria-expanded="false" aria-controls="videoPanel"><span class="hint-ico" aria-hidden="true">🎬</span><span class="hint-lbl" id="btnVideoLabel">영상 힌트</span></button>` : ''}
        <button class="hint-btn hint-main-btn" type="button" id="btnHintMain" aria-expanded="false" aria-controls="hintPanel"><span class="hint-ico" aria-hidden="true">💡</span><span class="hint-lbl" id="btnHintLabel">힌트 보기</span></button>
      </div>
      ${v ? `<div class="hint-panel video-panel" id="videoPanel">
        <div class="video-frame-holder" id="videoBody"></div>
        <div class="video-foot">
          <a class="video-fallback" href="${watch}" target="_blank" rel="noopener">▶ YouTube에서 직접 보기 ↗</a>
          <span class="muted small">${esc(v.label || '힌트 영상')} · ${esc(v.title || '')}</span>
        </div>
      </div>` : ''}
      <div class="hint-panel hint-panel-main" id="hintPanel">
        <div class="hint-content" id="hintContent"></div>
      </div>
    </div>`;
  }

  function renderHintPanel(q) {
    const panel = $('#hintPanel'), content = $('#hintContent'), btn = $('#btnHintMain'), lbl = $('#btnHintLabel');
    if (!panel || !content) return;
    const st = hintStage(q);
    if (st === 0) {
      content.innerHTML = '';
      panel.classList.remove('open');
    } else {
      const core = q.hints && q.hints[0] ? q.hints[0] : '';
      const finalText = st >= 2 ? decryptText('hint3|' + q.id, q.hint3) : '';
      const remain2 = st === 1 ? hint2RemainMs(q) : 0;
      const locked2 = st === 1 && remain2 > 0;
      content.innerHTML = `
        <div class="hint-step on"><span class="hint-tag">💡 핵심 힌트</span><p class="hint-text">${esc(core)}</p></div>
        ${st >= 2
          ? `<div class="hint-step final on"><span class="hint-tag amber">🔎 결정적 단서</span><p class="hint-text">${esc(finalText)}</p></div>`
          : locked2
            ? `<button type="button" class="btn btn-sm btn-final-hint is-locked" id="btnHintFinal" aria-disabled="true">🔎 결정적 단서 잠김 — ⏳ <span id="hint2Countdown">${fmtCountdown(remain2)}</span></button><p class="muted small" style="margin:0">${(q && Array.isArray(q.hintDelay) && q.hintDelay[1]) ? ('결정적 단서는 문제 시작 ' + hint2TotalSec(q) + '초 뒤 열립니다.') : '결정적 단서는 문제 시작 8분 뒤 열립니다.'}</p>`
            : `<button type="button" class="btn btn-sm btn-final-hint" id="btnHintFinal">🔎 결정적 단서 보기 (한 번 더!)</button>`}`;
      panel.classList.add('open');
    }
    if (btn) {
      btn.setAttribute('aria-expanded', st > 0 ? 'true' : 'false');
      btn.classList.toggle('is-open', st > 0);
      btn.classList.toggle('is-final', st >= 2);
    }
    if (lbl) lbl.textContent = st === 0 ? '힌트 보기' : (st === 1 ? '결정적 단서 보기' : '힌트 모두 열림');
  }

  function revealHintStage(q, idx) {
    if (!Array.isArray(state.hints[q.id])) state.hints[q.id] = [false, false];
    if (idx === 1 && hint2RemainMs(q) > 0) {
      toast(hint2LockedMsg(q));
      return;
    }
    if (state.hints[q.id][idx]) return;
    state.hints[q.id][idx] = true;
    state.hintsUsed += 1;
    save(); renderHud();
    const hs = $('#hintStat'); if (hs) { hs.classList.remove('bump'); void hs.offsetWidth; hs.classList.add('bump'); }
    renderHintPanel(q);
    SFX.hint();
    toast((idx === 0 ? '핵심 힌트 공개' : '결정적 단서 공개') + ' — 누적 힌트 ' + state.hintsUsed + '개');
  }

  // 두 번째 힌트 잠금 해제 감지·카운트다운 갱신 (setInterval 250ms에서 호출)
  function updateHint2UI(q) {
    if (hintStage(q) !== 1) return;
    const btn = $('#btnHintFinal'); if (!btn) return;
    const remain2 = hint2RemainMs(q);
    if (remain2 <= 0) {
      if (btn.getAttribute('aria-disabled') === 'true') renderHintPanel(q);
      return;
    }
    const c = $('#hint2Countdown');
    if (c) { const t = fmtCountdown(remain2); if (c.textContent !== t) c.textContent = t; }
  }

  // 힌트 해금 확인 · 카운트다운 갱신 (setInterval 250ms)
  function updateHintTimer() {
    if (state.phase !== 'question' || ui.solved) return;
    const q = currentQ(); if (!q) return;
    const cd = $('#hintCountdown'), tm = $('#hintCountdownTime'), bar = $('#hintBar'), zone = $('#hintZone');
    if (!cd || !bar) return;
    const remain = hintRemainMs(q);
    if (remain > 0) {
      if (tm) { const txt = fmtCountdown(remain); if (tm.textContent !== txt) tm.textContent = txt; }
      return;
    }
    if (!bar.hidden) { updateHint2UI(q); return; }   // 이미 열려 있다 — 2번째 힌트 카운트다운만 갱신
    cd.hidden = true;
    bar.hidden = false;
    bar.classList.remove('hint-reveal');
    void bar.offsetWidth;
    bar.classList.add('hint-reveal', 'hint-pulse');
    if (zone) { zone.classList.remove('is-locked'); zone.classList.add('is-ready'); }
    SFX.hint();
    if (q && Array.isArray(q.hintDelay) && q.hintDelay[0]) toast('⏳ ' + hintDelaySec(q) + '초 경과 — 힌트 버튼이 열렸다!');
    else toast('⏳ 5분 경과 — 힌트 버튼이 열렸다!');
    window.setTimeout(() => { const b = $('#hintBar'); if (b) b.classList.remove('hint-pulse'); }, 3400);
  }

  function bindHintEvents(q) {
    const btnHint = $('#btnHintMain');
    if (btnHint) btnHint.addEventListener('click', () => {
      const st = hintStage(q);
      if (st === 0) revealHintStage(q, 0);
      else if (st === 1) {
        const p = $('#hintPanel');
        if (p && !p.classList.contains('open')) { p.classList.add('open'); btnHint.setAttribute('aria-expanded', 'true'); SFX.click(); return; }
        if (hint2RemainMs(q) > 0) { toast(hint2LockedMsg(q)); return; }
        revealHintStage(q, 1);
      }
      else {
        const p = $('#hintPanel'); if (!p) return;
        p.classList.toggle('open');
        btnHint.setAttribute('aria-expanded', p.classList.contains('open') ? 'true' : 'false');
        SFX.click();
      }
    });
    const zone = $('#hintZone');
    if (zone) zone.addEventListener('click', (e) => {
      const fin = e.target.closest('#btnHintFinal');
      if (fin) {
        e.preventDefault();
        if (fin.getAttribute('aria-disabled') === 'true') {
          toast(hint2LockedMsg(q));
          return;
        }
        revealHintStage(q, 1);
      }
    });
    renderHintPanel(q);
  }

  function bindVideoHint(q) {
    const vt = $('#btnVideoToggle');
    if (!vt || !q.video) return;
    vt.addEventListener('click', () => {
      const panel = $('#videoPanel'), body = $('#videoBody'), lbl = $('#btnVideoLabel'); if (!panel || !body) return;
      const open = vt.getAttribute('aria-expanded') === 'true';
      if (open) {
        panel.classList.remove('open');
        vt.setAttribute('aria-expanded', 'false'); if (lbl) lbl.textContent = '영상 힌트';
        window.setTimeout(() => { if (vt.getAttribute('aria-expanded') === 'false') body.innerHTML = ''; }, 320);
      } else {
        // 버튼을 누를 때에만 iframe 생성 (초기 로딩 0 · 자동재생 차단 환경 대응)
        body.innerHTML = `<div class="video-frame"><iframe src="https://www.youtube-nocookie.com/embed/${encodeURIComponent(q.video.id)}?autoplay=1&rel=0" title="${esc(q.video.title || '힌트 영상')}" loading="lazy" allow="accelerometer; autoplay; clipboard-write; encrypted-media; gyroscope; picture-in-picture; web-share" allowfullscreen></iframe></div>`;
        void panel.offsetWidth; panel.classList.add('open');
        vt.setAttribute('aria-expanded', 'true'); if (lbl) lbl.textContent = '영상 힌트 닫기 ✕';
      }
      SFX.click();
    });
  }

  /* ---------- Question render ---------- */
  // 지도 단서에 붉은 점 ①·②·③ 핫스팟 + 큰 대체 버튼을 함께 붙인다(a1q6).
  function clueSpotHTML(c, i) {
    const spots = c.spots || [];
    const hot = spots.map((s, k) => `<button class="spot-hot" type="button" data-spot="${k}" data-spot-clue="${i}" style="left:${Number(s.x)}%;top:${Number(s.y)}%" aria-label="지점 ${esc(s.n)} 확대 사진과 지리 설명 보기"><span aria-hidden="true">${esc(s.n)}</span></button>`).join('');
    const btns = spots.map((s, k) => `<button class="btn btn-sm spot-btn" type="button" data-spot="${k}" data-spot-clue="${i}">${esc(s.n)} 지점 보기</button>`).join('');
    return `<figure class="clue spot-clue" style="margin:0">
            <div class="spot-map-wrap" id="spotMapWrap">
              <button class="zoom" type="button" data-zoom="${i}" aria-label="단서 이미지 크게 보기: ${esc(c.caption)}">
                <img src="${esc(c.img)}" alt="${esc(c.alt)}" decoding="async">
              </button>
              ${hot}
            </div>
            <figcaption class="clue-cap"><span>${esc(c.caption)}</span><span class="zoom-pill">탭해서 확대</span></figcaption>
            <div class="spot-btns" role="group" aria-label="지도 지점 확대 사진 보기">
              ${btns}
              <span class="muted small spot-note">지도 위 붉은 점이나 버튼을 누르면 해당 지점의 확대 사진과 지리 설명이 열립니다.</span>
            </div>
          </figure>`;
  }

  function clueDarkMapHTML(c, i) {
    const dm = c.darkmap || {};
    return `<figure class="clue darkmap-clue" style="margin:0">
            <div class="dm-wrap" id="dmWrap">
              <div class="dm-stage" id="dmStage" style="--dm-img:url('../${esc(c.img)}')" data-dm-clue="${i}">
                <img class="dm-lit" src="${esc(c.img)}" alt="${esc(c.alt)}" draggable="false" decoding="async">
                <img class="dm-dark" src="${esc(dm.dark || c.img)}" alt="" aria-hidden="true" draggable="false">
                <div class="dm-reveal" id="dmReveal" aria-hidden="true"></div>
              </div>
              <span class="muted small dm-note">안내도 위를 손가락(마우스)으로 천천히 문질러 작은 손전등 불빛으로 구석구석 비춰 보라.</span>
            </div>
            <figcaption class="clue-cap"><span>${esc(c.caption)}</span></figcaption>
          </figure>`;
  }

  function renderQuestion() {
    const ai = state.act, act = DATA.acts[ai], q = act.questions[state.q];
    if (!state.qEnter[q.id]) { state.qEnter[q.id] = Date.now(); save(); }
    if (!state.hints[q.id]) state.hints[q.id] = [false, false];
    initUiForQuestion(q);

    setScreen(`
      <div class="stack" id="qRoot">
        <div class="q-head">
          <span class="q-counter">ACT ${ai + 1} · ${esc(act.title)} · QUESTION ${state.q + 1} / ${act.questions.length}</span>
        </div>
        <h2 class="q-title">${esc(q.title)}</h2>
        <p class="q-prompt">${esc(q.prompt)}</p>
        ${q.clues.length && (!q.graphQuiz || graphSolved(q)) ? `<div class="clues">${q.clues.map((c, i) => (c.spots && c.spots.length ? clueSpotHTML(c, i) : (c.darkmap ? clueDarkMapHTML(c, i) : `
          <figure class="clue" style="margin:0">
            <button class="zoom" type="button" data-zoom="${i}" aria-label="단서 이미지 크게 보기: ${esc(c.caption)}">
              <img src="${c.img}" alt="${esc(c.alt)}" decoding="async">
            </button>
            <figcaption class="clue-cap"><span>${esc(c.caption)}</span><span class="zoom-pill">탭해서 확대</span></figcaption>
          </figure>`))).join('')}</div>` : ''}
        ${q.tip ? `<aside class="reason-tip" id="reasonTip" aria-label="추리 TIP"><p class="rt-text">${esc(q.tip)}</p></aside>` : ''}
        <div class="card q-card" id="qCard">
          <div id="answerArea">${answerAreaHTML(q)}</div>
          <div class="feedback" id="feedback" role="status" aria-live="polite"></div>
          ${ui.solved ? '' : hintsHTML(q)}
        </div>
      </div>`);
    screen.dataset.qid = q.id;      // 현재 문항 id (style.css의 문항별 규칙용)

    bindQuestionEvents(q, act);
    restoreFeedback();
  }

  function restoreFeedback() {
    const fb = $('#feedback');
    if (!fb || !ui.lastFeedback) return;
    fb.className = 'feedback show ' + ui.lastFeedback.type;
    fb.innerHTML = `<span aria-hidden="true">${ui.lastFeedback.type === 'bad' ? '✖' : '◆'}</span><span>${esc(ui.lastFeedback.text)}</span>`;
  }

  function showFeedback(type, text) {
    ui.lastFeedback = { type, text };
    const fb = $('#feedback');
    if (!fb) return;
    fb.className = 'feedback show ' + type;
    fb.innerHTML = `<span aria-hidden="true">${type === 'bad' ? '✖' : '◆'}</span><span>${esc(text)}</span>`;
    if (type === 'bad') {
      fb.classList.remove('shake'); void fb.offsetWidth; fb.classList.add('shake');
      window.setTimeout(() => { const f = $('#feedback'); if (f) f.classList.remove('shake'); }, 450);
    }
  }

  // 정답: 그린 플래시 + ‘봉인 단서 확보!’ 스탬프 바운스 / 오답: 쉐이크 + 레드 펄스
  let solveFxToken = 0;
  function playSolveFx() {
    const card = $('#qCard');
    if (!card) return;
    const token = ++solveFxToken;
    card.classList.remove('flash-good'); void card.offsetWidth; card.classList.add('flash-good');
    document.body.classList.remove('flash-good'); void document.body.offsetWidth; document.body.classList.add('flash-good');
    const stamp = document.createElement('div');
    stamp.className = 'solve-stamp';
    stamp.setAttribute('role', 'status');
    stamp.innerHTML = '<span class="stamp-ring" aria-hidden="true">🔓</span><b>봉인 단서 확보!</b>';
    card.appendChild(stamp);
    window.setTimeout(() => { stamp.classList.add('out'); }, 1500);
    window.setTimeout(() => {
      stamp.remove();
      if (token !== solveFxToken) return;
      card.classList.remove('flash-good');
      document.body.classList.remove('flash-good');
    }, 2000);
  }

  function playWrongFx() {
    const card = $('#qCard');
    if (!card) return;
    card.classList.remove('shake', 'flash-bad'); void card.offsetWidth;
    card.classList.add('shake', 'flash-bad');
    window.setTimeout(() => { const c = $('#qCard'); if (c) c.classList.remove('shake', 'flash-bad'); }, 620);
  }

  function resetUiForQuestion(q) {
    ui.currentQid = null; ui.solved = false; ui.lastFeedback = null; ui.compose = []; ui.dial = []; ui.sort = null;
    initUiForQuestion(q);
  }

  function bindQuestionEvents(q, act) {
    // 확대
    $$('[data-zoom]', screen).forEach((b) => b.addEventListener('click', () => {
      const i = Number(b.dataset.zoom); const c = q.clues[i]; openLightbox(c.img, c.alt, c.caption);
    }));

    // 지도 지점 확대(핫스팟 + 지점 보기 버튼) → 랜드마크 실사 사진 + 지리 설명 라이트박스
    $$('[data-spot]', screen).forEach((b) => b.addEventListener('click', (e) => {
      e.preventDefault(); e.stopPropagation();
      const ci = Number(b.dataset.spotClue), s = q.clues[ci] && q.clues[ci].spots ? q.clues[ci].spots[Number(b.dataset.spot)] : null;
      if (!s) return;
      SFX.click();
      openLightbox(s.img, s.alt || '', (s.title && !(s.text || '').startsWith(s.title) ? s.title + ' — ' : '') + (s.text || ''));
    }));

    // 옵션 채우기 (텍스트형 선택지)
    $$('[data-fill]', screen).forEach((b) => b.addEventListener('click', () => {
      const inp = $('#ansInput'); if (!inp) return;
      inp.value = b.dataset.fill;
      $$('[data-fill]', screen).forEach((x) => x.classList.toggle('sel', x === b));
      SFX.click(); inp.focus();
    }));

    // 제출
    const submit = $('#btnSubmit');
    if (submit) submit.addEventListener('click', () => submitAnswer(q, act));

    const inp = $('#ansInput');
    if (inp) {
      inp.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); submitAnswer(q, act); } });
      setTimeout(() => { try { if (window.innerWidth > 720) inp.focus({ preventScroll: true }); } catch (e) {} }, 60);
    }

    // codebuild 파트
    $$('[data-choice]', screen).forEach((b) => b.addEventListener('click', () => {
      const pi = Number(b.dataset.part), ci = Number(b.dataset.choice);
      ui.compose[pi] = ci;
      $$(`[data-part="${pi}"][data-choice]`, screen).forEach((x) => x.classList.toggle('sel', x === b));
      const sq = b.closest('.subq'); if (sq) sq.classList.remove('is-wrong');
      updateCompose(q); SFX.click();
    }));
    $$('[data-partinput]', screen).forEach((el) => {
      el.addEventListener('input', () => {
        el.value = el.value.replace(/[^0-9]/g, '');
        ui.compose[Number(el.dataset.partinput)] = el.value;
        updateCompose(q);
      });
      el.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); submitAnswer(q, act); } });
    });

    // dial
    $$('[data-inc]', screen).forEach((b) => b.addEventListener('click', () => {
      const i = Number(b.dataset.inc), d = Number(b.dataset.d);
      ui.dial[i] = (ui.dial[i] + d + 10) % 10;
      const w = b.closest('.wheel'); if (w) $('.digit', w).textContent = String(ui.dial[i]);
      SFX.dialTick();
    }));
    $$('[data-digit]', screen).forEach((d) => d.addEventListener('click', () => {
      const i = Number(d.dataset.digit);
      ui.dial[i] = (ui.dial[i] + 1) % 10;
      d.textContent = String(ui.dial[i]);
      SFX.dialTick();
    }));

    // 영문 알파벳 다이얼 자물쇠 (a1q7)
    $$('[data-ainc]', screen).forEach((b) => b.addEventListener('click', () => {
      const i = Number(b.dataset.ainc), d = Number(b.dataset.d);
      ui.alpha[i] = (ui.alpha[i] + d + 26) % 26;
      const w = b.closest('.wheel'); if (w) $('.digit', w).textContent = String.fromCharCode(65 + ui.alpha[i]);
      SFX.dialTick();
    }));
    $$('[data-adigit]', screen).forEach((d) => d.addEventListener('click', () => {
      const i = Number(d.dataset.adigit);
      ui.alpha[i] = (ui.alpha[i] + 1) % 26;
      d.textContent = String.fromCharCode(65 + ui.alpha[i]);
      SFX.dialTick();
    }));

    // a2q9 국경 안내판: 문장을 눌러 ○/✕ 메모 표시 (정답 판정은 아래 4자리 다이얼)
    $$('[data-bmark]', screen).forEach((b) => b.addEventListener('click', () => {
      const i = Number(b.dataset.bmark);
      if (!ui.borderMarks) ui.borderMarks = q.borderStatements.map(() => 0);
      ui.borderMarks[i] = (ui.borderMarks[i] + 1) % 3;
      const m = ui.borderMarks[i];
      b.classList.toggle('o', m === 1); b.classList.toggle('x', m === 2);
      const tag = b.querySelector('.bm-tag');
      if (tag) tag.textContent = m === 1 ? '○' : (m === 2 ? '✕' : '−');
      b.setAttribute('aria-pressed', m ? 'true' : 'false');
      SFX.click();
    }));

    // 원형 금고 회전 다이얼 (a2q1)
    $$('[data-safe-dir]', screen).forEach((b) => b.addEventListener('click', () => onSafeTurn(b.dataset.safeDir)));
    const safeReset = $('#btnSafeReset');
    if (safeReset) safeReset.addEventListener('click', () => { ui.safe = { rot: 0, steps: [] }; SFX.click(); updateSafeDial(); });

    // a3q1 어두운 안내도: 작은 손전등 포인터로 비추기(구역 전등 스위치 없음)
    const dmStage = $('#dmStage');
    if (dmStage) {
      const dmReveal = $('#dmReveal');
      const setDm = (e) => {
        const r = dmStage.getBoundingClientRect();
        if (!r.width) return;
        const x = Math.max(0, Math.min(r.width, e.clientX - r.left));
        const y = Math.max(0, Math.min(r.height, e.clientY - r.top));
        dmStage.style.setProperty('--mx', x.toFixed(1) + 'px');
        dmStage.style.setProperty('--my', y.toFixed(1) + 'px');
        if (dmReveal) dmReveal.classList.add('on');
      };
      const hideDm = () => { if (dmReveal) dmReveal.classList.remove('on'); };
      dmStage.addEventListener('pointerdown', (e) => {
        setDm(e);
        if (e.pointerType !== 'mouse') { try { dmStage.setPointerCapture(e.pointerId); } catch (err) {} }
      });
      dmStage.addEventListener('pointermove', (e) => {
        if (e.pointerType === 'mouse') { setDm(e); return; }
        let captured = false;
        try { captured = dmStage.hasPointerCapture(e.pointerId); } catch (err) {}
        if (e.buttons || captured) setDm(e);
      });
      dmStage.addEventListener('pointerleave', (e) => { if (e.pointerType === 'mouse') hideDm(); });
      dmStage.addEventListener('pointerup', (e) => { if (e.pointerType !== 'mouse') hideDm(); });
      dmStage.addEventListener('pointercancel', hideDm);
    }

    // 2칸 입력형(pair: 금액 + 공항 이름) — 입력하면 틀린 칸 표시를 지우고 Enter로 제출
    $$('[data-pairinput]', screen).forEach((el) => {
      el.addEventListener('input', () => { const f = el.closest('.subq'); if (f) f.classList.remove('is-wrong'); });
      el.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); submitAnswer(q, act); } });
    });
    // a2q6 1단계: 수요·공급 그래프 (위임 — refreshAnswerArea 후에도 유지)
    if (q.graphQuiz) {
      const areaG = $('#answerArea');
      if (areaG) areaG.addEventListener('click', (e) => {
        const gb = e.target.closest('[data-gq]');
        if (gb) {
          const g = graphState(q); if (g.solved) return;
          const w = gb.dataset.gq, v = Number(gb.dataset.gqv);
          if (w === 'D') g.d = v; else g.s = v;
          save(); SFX.click(); refreshAnswerArea(q); return;
        }
        if (e.target.closest('#btnGraphCheck')) { graphCheck(q); return; }
      });
    }
    // a2q3 등 텍스트형 문항의 조각 퍼즐(위임 — refreshAnswerArea 후에도 유지)
    if (q.jigsaw && q.inputType !== 'wordcards') {
      const areaJ = $('#answerArea');
      if (areaJ) areaJ.addEventListener('click', (e) => {
        if (ui.solved) return;
        if (e.target.closest('#btnSubmit')) { submitAnswer(q, act); return; }
        const jt = e.target.closest('[data-jpos]');
        if (jt) { onJigsawTile(q, Number(jt.dataset.jpos)); return; }
        if (e.target.closest('#btnJigsawShuffle')) { resetJigsaw(q); return; }
      });
    }
    // a2q6 2단계: GDP 제목 매칭 (위임)
    if (q.gdpMatch) {
      const areaD = $('#answerArea');
      if (areaD) areaD.addEventListener('click', (e) => {
        if (ui.solved) return;
        if (e.target.closest('#btnSubmit')) { submitAnswer(q, act); return; }
        const chip = e.target.closest('[data-gdp-chip]');
        if (chip) {
          const p = Number(chip.dataset.gdpChip);
          if ((ui.gdp || []).includes(p)) return;
          ui.gdpPick = (ui.gdpPick === p) ? null : p;
          SFX.click(); refreshAnswerArea(q); return;
        }
        const slot = e.target.closest('[data-gdp-slot]');
        if (slot) {
          const i = Number(slot.dataset.gdpSlot);
          if (!ui.gdp) ui.gdp = Array(q.gdpMatch.desc.length).fill(null);
          if (ui.gdpPick != null) { ui.gdp[i] = ui.gdpPick; ui.gdpPick = null; SFX.click(); refreshAnswerArea(q); return; }
          if (ui.gdp[i] != null) { ui.gdp[i] = null; SFX.click(); refreshAnswerArea(q); return; }
          return;
        }
        if (e.target.closest('#btnGdpReset')) { ui.gdp = Array(q.gdpMatch.desc.length).fill(null); ui.gdpPick = null; SFX.click(); refreshAnswerArea(q); return; }
      });
    }
    // 완성 사진 확대 보기 (a2q3 4×4 복원 후)
    $$('[data-jigsaw-zoom]', screen).forEach((b) => b.addEventListener('click', () => {
      if (!q.jigsaw) return; SFX.click();
      openLightbox(q.jigsaw.img, q.jigsaw.alt || '', (q.jigsaw.title || '복원 완성 사진') + ' — 복원 완료!');
    }));
    const pair0 = $('[data-pairinput="0"]', screen);
    if (pair0) setTimeout(() => { try { if (window.innerWidth > 720) pair0.focus({ preventScroll: true }); } catch (e) {} }, 60);

    // 인터랙티브 위젯 (타일·키패드·암호보드·급식표·낱말카드·미로)
    if (WIDGET_TYPES.includes(q.inputType)) bindWidgetEvents(q, act);

    // YouTube 힌트 영상 토글 (클릭 시에만 iframe 생성)
    bindVideoHint(q);

    // sort
    if (q.inputType === 'sort') bindSortEvents(q, act);

    // 힌트 (초단순화: 영상 힌트 토글 + 2단계 힌트)
    bindHintEvents(q);

    // 다음 단서로 이동 — 자물쇠 해제 · 철문 열리는 소리 재생
    const next = $('#btnNext');
    if (next) next.addEventListener('click', () => {
      SFX.unlock();
      if (state.q + 1 < act.questions.length) { state.q += 1; ui.currentQid = null; ui.solved = false; ui.lastFeedback = null; go('question'); }
      else { go(state.act <= 1 ? 'sealBreak' : 'actClear'); }
    });
  }

  function updateCompose(q) {
    const c = $('#compose'); if (!c) return;
    c.outerHTML = composeHTML(q);
  }


  /* ---------- 정답 판정 ---------- */
  // 2칸 입력(pair): 금액은 숫자만 남기고(쉼표·공백·‘원’ 제거), 공항 이름은 한글·영문만 남긴다.
  function pairValues(q) {
    return (q.parts || []).map((p, i) => {
      const el = $(`[data-pairinput="${i}"]`, screen);
      const raw = el ? el.value.trim() : '';
      return p.numeric ? raw.replace(/[^0-9]/g, '') : normalize(raw);
    });
  }

  function submitAnswer(q, act) {
    if (ui.solved) return;
    let value = '';
    if (q.inputType === 'text' || q.inputType === 'digits') {
      const inp = $('#ansInput'); value = inp ? inp.value.trim() : '';
      if (!value) { toast('정답을 입력해 주세요.'); if (inp) inp.focus(); return; }
    } else if (q.inputType === 'codebuild') {
      if (q.gdpMatch) {
        if (!ui.gdp || ui.gdp.some((v) => v == null)) { toast('5칸의 제목을 모두 채워 주세요.'); return; }
        value = ui.gdp.map((p) => String(p + 1)).join('');
      } else {
        const need = q.parts.map((p, i) => (p.kind === 'input' ? (ui.compose[i] || '').trim() : ui.compose[i]));
        const missing = need.some((v) => v === null || v === '' || v === undefined);
        if (missing) { toast('모든 칸을 채워 주세요.'); return; }
        value = composeString(q);
      }
    } else if (q.inputType === 'dial') {
      value = ui.dial.join('');
      if (SHA256(value) !== DATA.teacher.hash && q.parts && q.parts.length) {
        const missingOpt = q.parts.some((_, i) => {
          const sel = $$(`[data-part="${i}"].opt.sel`, screen); return sel.length === 0;
        });
        if (missingOpt) { toast(q.parts.length >= 4 ? '4문항의 정답 번호를 모두 선택해 주세요.' : '문항의 답을 모두 선택해 주세요.'); return; }
      }
    } else if (q.inputType === 'letterdial') {
      value = (ui.alpha || []).map((n) => String.fromCharCode(65 + n)).join('');
    } else if (q.inputType === 'oxtext') {
      const inp = $('#ansInput'); const txt = inp ? inp.value.trim() : '';
      if (!txt) { toast('핵심 용어를 입력해 주세요.'); if (inp) inp.focus(); return; }
      const missingOpt = (q.parts || []).some((_, i) => $$(`[data-part="${i}"].opt.sel`, screen).length === 0);
      if (missingOpt) { toast('O/X 문항을 모두 선택해 주세요.'); return; }
      value = txt;
    } else if (q.inputType === 'multi') {
      const missing = q.parts.some((_, i) => ui.compose[i] == null);
      if (missing) { toast('4문항의 답을 모두 선택해 주세요.'); return; }
      value = q.parts.map((_, i) => String(ui.compose[i] + 1)).join('');
    } else if (q.inputType === 'safeDial') {
      if (!ui.safe || !ui.safe.steps.length) { toast('금고 다이얼을 먼저 돌려 주세요.'); return; }
      const missSel = q.parts.some((_, i) => ui.compose[i] == null);
      if (missSel) { toast('4문항의 정답 번호를 모두 선택해 주세요.'); return; }
      value = q.parts.map((_, i) => String(ui.compose[i] + 1)).join('') + '|' + safeRecordString();
    } else if (q.inputType === 'pair') {
      const raws = (q.parts || []).map((_, i) => { const el = $(`[data-pairinput="${i}"]`, screen); return el ? el.value.trim() : ''; });
      const emptyIdx = raws.findIndex((v) => !v);
      if (emptyIdx >= 0) {
        toast('결제 금액과 공항 이름을 모두 입력해 주세요.');
        const el = $(`[data-pairinput="${emptyIdx}"]`, screen); if (el) el.focus();
        return;
      }
      const vals = pairValues(q);
      if (!vals[0]) { toast('결제 금액은 숫자로 입력해 주세요. (예: 12000)'); const el = $('[data-pairinput="0"]', screen); if (el) el.focus(); return; }
      if (!vals[1]) { toast('공항 이름을 한글이나 영문으로 입력해 주세요.'); const el = $('[data-pairinput="1"]', screen); if (el) el.focus(); return; }
      value = vals.join('|');
    } else if (WIDGET_TYPES.includes(q.inputType)) {
      const res = widgetValue(q);
      if (res.error) { toast(res.error); return; }
      value = res.value;
    } else if (q.inputType === 'sort') {
      if (ui.sort && ui.sort.timeout) { toast('시간 초과! 다시 도전을 눌러 주세요.'); return; }
      value = ui.sort.order.join('');
    }

    // 선생님 코드(해시 일치) 입력 시: 교사 모드 영구 ON + 오답 처리 없이 바로 다음 문제로 이동
    if (value && SHA256(value) === DATA.teacher.hash) {
      sessionTeacherPass = value;
      unlockTeacher(value);
      state.solvedAt[q.id] = Date.now();
      state.cleared[state.act] = Math.max(state.cleared[state.act] || 0, state.q + 1);
      SFX.unlock();
      if (state.q + 1 < act.questions.length) {
        state.q += 1; ui.currentQid = null; ui.solved = false; ui.lastFeedback = null;
        save(); toast('🛠 교사 코드 확인 — 다음 문제로 이동!'); go('question');
      } else {
        if (state.act === DATA.acts.length - 1) state.endedAt = Date.now();
        save(); toast('🛠 교사 코드 확인 — 다음 단계로 이동!'); go(state.act <= 1 ? 'sealBreak' : 'actClear');
      }
      return;
    }

    const ok = q.hashes.includes(hashAnswer(value));
    if (ok) {
      ui.solved = true; ui.lastFeedback = null;
      state.solvedAt[q.id] = Date.now();
      state.cleared[state.act] = Math.max(state.cleared[state.act] || 0, state.q + 1);
      const isLastOfAct = state.q + 1 >= act.questions.length;
      const isLastAct = state.act === DATA.acts.length - 1;
      if (isLastOfAct && isLastAct) state.endedAt = Date.now();
      save();
      SFX.unlock();
      render();
      playSolveFx();
      // ACT 1·2의 마지막 단서 통과 → 중간 결과 페이지(actClear) 없이 곧바로 봉인 파열/해제 영상으로 직행
      if (state.q + 1 >= act.questions.length && state.act <= 1) {
        const solvedAct = state.act, solvedQ = state.q;
        window.setTimeout(() => {
          if (state.phase === 'question' && ui.solved && state.act === solvedAct && state.q === solvedQ) go('sealBreak');
        }, 950);
      }
    } else {
      SFX.wrong();
      state.wrong[q.id] = (state.wrong[q.id] || 0) + 1;
      save();
      const prev = ui.lastWrong[q.id];
      let msg;
      if (q.inputType === 'pair' && Array.isArray(q.partHashes)) {
        // 2칸 입력: 금액이 틀렸는지 공항 이름이 틀렸는지 구분해 안내 (정답 값은 노출하지 않는다)
        const vals = pairValues(q);
        const wrongParts = q.partHashes.map((hs, i) => !(Array.isArray(hs) ? hs : [hs]).includes(hashAnswer(vals[i])));
        (q.parts || []).forEach((_, i) => { const f = $(`[data-pair="${i}"]`, screen); if (f) f.classList.toggle('is-wrong', !!wrongParts[i]); });
        if (wrongParts[0] && wrongParts[1]) msg = '결제 금액과 공항 이름이 모두 틀렸다. ①·②를 다시 구해 (① × ②) × 100원을 계산하고, 가격표에서 같은 금액을 찾아라.';
        else if (wrongParts[0]) msg = '공항 이름은 맞다! 틀린 곳은 ‘결제 금액’뿐이다 — ①과 ②를 다시 구해 (① × ②) × 100원을 정확히 계산하라.';
        else msg = '결제 금액은 맞다! 틀린 곳은 ‘공항 이름’뿐이다 — 가격표에서 그 금액과 같은 줄에 있는 공항을 다시 찾아라.';
      } else if (q.inputType === 'oxtext' && Array.isArray(q.partHashes)) {
        const wrongLabels = [];
        q.parts.forEach((p, i) => {
          const sel = ui.compose[i];
          const hs = Array.isArray(q.partHashes[i]) ? q.partHashes[i] : [q.partHashes[i]];
          const okPart = sel != null && hs.includes(hashAnswer(String(sel + 1)));
          const sq = $(`[data-part="${i}"].subq`, screen);
          if (sq) sq.classList.toggle('is-wrong', !okPart);
          if (!okPart) wrongLabels.push(p.label || ((i + 1) + '번'));
        });
        const inpE = $('#ansInput');
        const termOk = !!inpE && q.hashes.includes(hashAnswer(inpE.value.trim()));
        if (wrongLabels.length && !termOk) msg = 'O/X 판별(' + wrongLabels.join(' · ') + ')과 핵심 용어가 모두 맞지 않는다. 붉게 표시된 문항을 다시 고르고, 용어도 다시 생각해 보라.';
        else if (wrongLabels.length) msg = '핵심 용어는 맞다! 틀린 곳은 ‘O/X 판별’뿐이다 — 붉게 표시된 ' + wrongLabels.join(' · ') + ' 문항을 다시 골라라.';
        else msg = 'O/X 판별은 모두 맞다! 틀린 곳은 ‘핵심 용어’뿐이다 — 자료에서 노년층 비율이 높아지고 생산가능인구가 줄어드는 현상을 가리키는 말을 다시 떠올려라.';
      } else if (q.inputType === 'codebuild' && q.gdpMatch && Array.isArray(q.partHashes)) {
        // GDP 제목 매칭: 틀린 칸 번호만 표시(정답 제목은 직접 말하지 않는다)
        const wrongCards = [];
        ui.gdp.forEach((p, i) => {
          const hs = Array.isArray(q.partHashes[i]) ? q.partHashes[i] : [q.partHashes[i]];
          const okc = hs.includes(hashAnswer(String(p + 1)));
          const card = $(`[data-gdp-card="${i}"]`, screen);
          if (card) card.classList.toggle('is-wrong', !okc);
          if (!okc) wrongCards.push((i + 1) + '번');
        });
        msg = '제목이 맞지 않는 칸: ' + wrongCards.join(' · ') + ' — 붉게 표시된 칸의 설명을 다시 읽고 알맞은 제목을 골라라.';
      } else if ((q.inputType === 'dial' || q.inputType === 'safeDial' || q.inputType === 'multi') && Array.isArray(q.partHashes)) {
        // 선택(개념)이 틀렸는지 다이얼 숫자/회전 순서가 틀렸는지 구분해 피드백
        const wrongLabels = [];
        q.parts.forEach((p, i) => {
          const sel = ui.compose[i];
          const hs = Array.isArray(q.partHashes[i]) ? q.partHashes[i] : [q.partHashes[i]];
          const okPart = sel != null && hs.includes(hashAnswer(String(sel + 1)));
          const sq = $(`[data-part="${i}"].subq`, screen);
          if (sq) sq.classList.toggle('is-wrong', !okPart);
          if (!okPart) wrongLabels.push(p.label || (i + 1) + '번');
        });
        if (wrongLabels.length) {
          msg = '보기 선택이 틀렸다! 붉게 표시된 ' + wrongLabels.join(' · ') + ' 문항의 보기를 다시 골라라.';
        } else if (q.inputType === 'safeDial') {
          msg = '보기 선택은 모두 맞다! 틀린 곳은 ‘금고 회전 순서’뿐이다 — ①← ②→ ③← ④→ 방향과 각 칸 수를 다시 확인해 돌려 보라.';
        } else {
          msg = '보기 선택은 모두 맞다! 틀린 곳은 ‘다이얼 숫자’뿐이다 — 다이얼을 다시 맞춰 보라.';
        }
      } else {
        const pool = (q.wrong && q.wrong.length) ? q.wrong : act.wrong;
        let idx = Math.floor(Math.random() * pool.length);
        if (pool.length > 1 && pool[idx] === prev) idx = (idx + 1) % pool.length;
        ui.lastWrong[q.id] = pool[idx];
        msg = pool[idx];
      }
      showFeedback('bad', msg);
      playWrongFx();
      if (q.inputType === 'sort') {
        const sl = $('#sortList');
        if (sl) { sl.classList.remove('sort-wrong'); void sl.offsetWidth; sl.classList.add('sort-wrong'); setTimeout(() => { const s2 = $('#sortList'); if (s2) s2.classList.remove('sort-wrong'); }, 650); }
      }
    }
  }

  /* ---------- Sort mini-game (선택 강조 · FLIP 교환 애니메이션 · 순번 배지 · 토스트) ---------- */
  let sortDragId = null;
  let sortAnimTimer = null;
  let sortToastTimer = null;

  function sortToast(msg) {
    const t = $('#sortToast'); if (!t) return;
    t.textContent = msg;
    t.classList.remove('show'); void t.offsetWidth; t.classList.add('show');
    clearTimeout(sortToastTimer);
    sortToastTimer = setTimeout(() => { const el = $('#sortToast'); if (el) el.classList.remove('show'); }, 900);
  }

  function renderSortChrome(q) {
    const ph = $('#sortPickHint');
    if (ph) { ph.innerHTML = sortPickHintHTML(q); ph.classList.toggle('on', !!(ui.sort && ui.sort.picked)); }
    const l = $('#sortList');
    if (l) l.classList.toggle('has-pick', !!(ui.sort && ui.sort.picked));
  }

  // FLIP: 이전 위치(rect)를 기록 → 다시 그리기 → 이전 위치에서 제자리로 transform 전환(≈300ms)
  function rerenderSort(q, opts) {
    const list = $('#sortList'); if (!list) return;
    opts = opts || {};
    const before = {};
    $$('.sort-card', list).forEach((c) => { before[c.dataset.sid] = c.getBoundingClientRect(); });
    const swapped = new Set(opts.swapped || []);
    list.innerHTML = sortListHTML(q);
    const after = $$('.sort-card', list);
    after.forEach((c) => {
      const id = c.dataset.sid;
      const b = before[id];
      if (b && !opts.noAnim) {
        const a = c.getBoundingClientRect();
        const dx = b.left - a.left, dy = b.top - a.top;
        if (Math.abs(dx) > 0.5 || Math.abs(dy) > 0.5) {
          c.style.transition = 'none';
          c.style.transform = `translate(${dx}px, ${dy}px)`;
          void c.offsetWidth;
          c.style.transition = '';
          c.style.transform = '';
          c.classList.add('is-moving');
        }
      }
      if (swapped.has(id)) c.classList.add('is-swapped');
    });
    renderSortChrome(q);
    clearTimeout(sortAnimTimer);
    sortAnimTimer = setTimeout(() => {
      const l2 = $('#sortList'); if (!l2) return;
      $$('.sort-card.is-swapped, .sort-card.is-moving', l2).forEach((x) => x.classList.remove('is-swapped', 'is-moving'));
    }, 680);
  }

  function bindSortEvents(q, act) {
    const list = $('#sortList');
    if (!list || list.dataset.bound === '1') return;
    list.dataset.bound = '1';

    list.addEventListener('click', (e) => {
      if (ui.sort.timeout) return;
      const mv = e.target.closest('[data-move]');
      if (mv) {
        e.stopPropagation();
        const id = mv.dataset.move, d = Number(mv.dataset.d);
        const i = ui.sort.order.indexOf(id), j = i + d;
        if (j < 0 || j >= ui.sort.order.length) return;
        const other = ui.sort.order[j];
        const t = ui.sort.order[i]; ui.sort.order[i] = ui.sort.order[j]; ui.sort.order[j] = t;
        ui.sort.picked = null;
        rerenderSort(q, { swapped: [id, other] });
        sortToast(`${numCircle(i + 1)} ↔ ${numCircle(j + 1)} 자리 교환!`);
        SFX.click();
        return;
      }
      const card = e.target.closest('.sort-card');
      if (!card) return;
      const id = card.dataset.sid;
      if (ui.sort.picked === null) {
        ui.sort.picked = id;
        rerenderSort(q, { noAnim: true });
        SFX.click();
      } else if (ui.sort.picked === id) {
        ui.sort.picked = null;
        rerenderSort(q, { noAnim: true });
        SFX.click();
      } else {
        const a = ui.sort.order.indexOf(ui.sort.picked), b2 = ui.sort.order.indexOf(id);
        const pa = ui.sort.order[a], pb = ui.sort.order[b2];
        ui.sort.order[a] = pb; ui.sort.order[b2] = pa;
        ui.sort.picked = null;
        rerenderSort(q, { swapped: [pa, pb] });
        sortToast(`${numCircle(a + 1)} ↔ ${numCircle(b2 + 1)} 자리 교환!`);
        SFX.click();
      }
    });
    list.addEventListener('dragstart', (e) => {
      const card = e.target.closest('.sort-card'); if (!card) return;
      sortDragId = card.dataset.sid; card.classList.add('dragging');
      if (ui.sort.picked !== null) { ui.sort.picked = null; renderSortChrome(q); }
      try { e.dataTransfer.setData('text/plain', sortDragId); e.dataTransfer.effectAllowed = 'move'; } catch (err) {}
    });
    list.addEventListener('dragend', (e) => {
      const card = e.target.closest('.sort-card'); if (card) card.classList.remove('dragging');
      sortDragId = null;
      $$('.sort-card.over', list).forEach((c) => c.classList.remove('over'));
    });
    list.addEventListener('dragover', (e) => {
      const card = e.target.closest('.sort-card');
      if (card) { e.preventDefault(); $$('.sort-card.over', list).forEach((c) => c.classList.remove('over')); card.classList.add('over'); }
    });
    list.addEventListener('dragleave', (e) => { const card = e.target.closest('.sort-card'); if (card) card.classList.remove('over'); });
    list.addEventListener('drop', (e) => {
      const card = e.target.closest('.sort-card'); if (!card) return;
      e.preventDefault(); card.classList.remove('over');
      if (ui.sort.timeout) return;
      const from = sortDragId || (e.dataTransfer && e.dataTransfer.getData('text/plain'));
      const to = card.dataset.sid;
      if (!from || from === to) return;
      const a2 = ui.sort.order.indexOf(from), b3 = ui.sort.order.indexOf(to);
      if (a2 < 0 || b3 < 0) return;
      ui.sort.order.splice(a2, 1);
      ui.sort.order.splice(b3, 0, from);
      ui.sort.picked = null;
      rerenderSort(q, { swapped: [from, to] });
      sortToast(`${numCircle(a2 + 1)} → ${numCircle(b3 + 1)} 자리 이동!`);
      SFX.click();
    });
  }

  function updateSortTimer() {
    if (state.phase !== 'question' || ui.solved) return;
    const q = currentQ(); if (!q || q.inputType !== 'sort' || !ui.sort) return;
    const bar = $('#sortBar'); const lbl = $('#sortTimeLabel'); const i = bar ? bar.firstElementChild : null;
    if (ui.sort.timeout) { if (i) i.style.width = '0%'; if (lbl) lbl.textContent = '시간 초과'; return; }
    if (!ui.sort.deadline) return;
    const remain = Math.max(0, ui.sort.deadline - Date.now());
    const total = (q.sortTime || 90) * 1000;
    if (i) i.style.width = Math.max(0, Math.min(100, remain / total * 100)) + '%';
    if (bar) bar.classList.toggle('low', remain < 20000);
    if (lbl) lbl.textContent = '남은 시간 ' + Math.ceil(remain / 1000) + '초';
    if (remain <= 0) {
      ui.sort.timeout = true; ui.sort.deadline = null; ui.sort.picked = null;
      ui.sort.order = q.cards.map((c) => c.id);
      rerenderSort(q, { noAnim: true });
      SFX.wrong();
      showFeedback('bad', '시간 초과 — 보고서가 다시 흩어졌다. ‘다시 도전’을 눌러 다시 맞춰라.');
      addRetryButton(q, DATA.acts[state.act]);
    }
  }

  function addRetryButton(q, act) {
    if ($('#btnRetrySort')) return;
    const wrap = $('#sortWrap');
    if (!wrap) return;
    const row = document.createElement('div');
    row.className = 'row';
    row.innerHTML = '<button class="btn" id="btnRetrySort" type="button">90초 다시 도전 ↻</button>';
    wrap.appendChild(row);
    $('#btnRetrySort').addEventListener('click', () => {
      ui.sort = { order: q.cards.map((c) => c.id), picked: null, deadline: Date.now() + (q.sortTime || 90) * 1000, timeout: false };
      rerenderSort(q, { noAnim: true });
      showFeedback('bad', ''); ui.lastFeedback = null;
      const fb = $('#feedback'); if (fb) fb.className = 'feedback';
      row.remove(); SFX.click();
    });
  }

  /* ============================================================
     인터랙티브 위젯 (타일 · 다이얼 · 키패드 · 암호보드 · 급식표 · 낱말카드 · 미로)
     ============================================================ */
  const HANGUL_CHO = ['ㄱ', 'ㄲ', 'ㄴ', 'ㄷ', 'ㄸ', 'ㄹ', 'ㅁ', 'ㅂ', 'ㅃ', 'ㅅ', 'ㅆ', 'ㅇ', 'ㅈ', 'ㅉ', 'ㅊ', 'ㅋ', 'ㅌ', 'ㅍ', 'ㅎ'];
  const HANGUL_JUNG = ['ㅏ', 'ㅐ', 'ㅑ', 'ㅒ', 'ㅓ', 'ㅔ', 'ㅕ', 'ㅖ', 'ㅗ', 'ㅘ', 'ㅙ', 'ㅚ', 'ㅛ', 'ㅜ', 'ㅝ', 'ㅞ', 'ㅟ', 'ㅠ', 'ㅡ', 'ㅢ', 'ㅣ'];
  const HANGUL_JONG = ['', 'ㄱ', 'ㄲ', 'ㄳ', 'ㄴ', 'ㄵ', 'ㄶ', 'ㄷ', 'ㄹ', 'ㄺ', 'ㄻ', 'ㄼ', 'ㄽ', 'ㄾ', 'ㄿ', 'ㅀ', 'ㅁ', 'ㅂ', 'ㅄ', 'ㅅ', 'ㅆ', 'ㅇ', 'ㅈ', 'ㅊ', 'ㅋ', 'ㅌ', 'ㅍ', 'ㅎ'];
  function hangulSyllable(cho, jung, jong) {
    const i = HANGUL_CHO.indexOf(cho), j = HANGUL_JUNG.indexOf(jung), k = HANGUL_JONG.indexOf(jong || '');
    if (i < 0 || j < 0 || k < 0) return null;
    return String.fromCharCode(0xAC00 + (i * 21 + j) * 28 + k);
  }
  function refreshAnswerArea(q) {
    const a = $('#answerArea');
    if (!a) return;
    // 모바일에서 카드를 집을 때마다 화면이 튀지 않도록 스크롤 위치를 보존한다
    const y = window.scrollY || window.pageYOffset || 0;
    a.innerHTML = answerAreaHTML(q);
    const y2 = window.scrollY || window.pageYOffset || 0;
    if (Math.abs(y2 - y) > 1) window.scrollTo(0, y);
  }

  /* ----- 글자 타일 (a1q1) ----- */
  function tileFresh(q) {
    return { slots: Array.from({ length: (q.groups || []).length * 3 }, () => null), tray: q.tiles.map((_, i) => i), held: null };
  }
  function tileGroupPreview(q, gi, t) {
    const vals = [0, 1, 2].map((si) => t.slots[gi * 3 + si]);
    if (vals.some((v) => v == null)) return { text: '?', cls: '' };
    const ch = hangulSyllable(q.tiles[vals[0]], q.tiles[vals[1]], q.tiles[vals[2]]);
    return ch ? { text: ch, cls: 'ok' } : { text: '✕', cls: 'bad' };
  }
  function tileHTML(q) {
    const t = ui.tile || tileFresh(q);
    const groupsHtml = (q.groups || []).map((g, gi) => {
      const slots = g.roles.map((role, si) => {
        const idx = gi * 3 + si;
        const tid = t.slots[idx];
        const val = tid == null ? '' : q.tiles[tid];
        return `<button type="button" class="tile-slot${val ? ' filled' : ''}${t.held === idx ? ' held' : ''}" data-tslot="${idx}" aria-label="${esc(g.label)} ${esc(role)} 칸${val ? ' — ' + esc(val) : ' (비어 있음)'}"><span class="role">${esc(role)}</span><span class="val">${val ? esc(val) : ''}</span></button>`;
      }).join('');
      const prev = tileGroupPreview(q, gi, t);
      return `<div class="syllable">
        <div class="syl-preview${prev.cls ? ' ' + prev.cls : ''}">${esc(prev.text)}</div>
        <div class="tile-slots">${slots}</div>
        <div class="syl-label">${esc(g.label)}</div>
      </div>`;
    }).join('');
    const tray = t.tray.map((tid) => `<button type="button" class="tile" data-ttile="${tid}" aria-label="글자 타일 ${esc(q.tiles[tid])}">${esc(q.tiles[tid])}</button>`).join('');
    return `<div class="tile-puzzle" id="tilePuzzle">
      <div class="tile-groups">${groupsHtml}</div>
      <div class="tile-tray" id="tileTray" aria-label="글자 타일 트레이">${tray || '<span class="muted small">타일을 모두 끼웠다</span>'}</div>
      <div class="row"><button class="btn btn-sm" id="btnTileReset" type="button">타일 흩어 놓기 ↻</button><button class="btn btn-primary" id="btnSubmit" type="button">잠금 해제</button></div>
      <p class="muted small">트레이의 타일을 탭하면 빈칸에 들어간다. 칸에 든 타일을 탭한 뒤 다른 칸을 탭하면 자리를 바꾸고, 같은 칸을 다시 탭하면 타일이 빠진다.</p>
    </div>`;
  }
  function onTileTray(q, tid) {
    const t = ui.tile; if (!t || !t.tray.includes(tid)) return;
    const empty = t.slots.findIndex((v) => v == null);
    if (empty < 0) { toast('빈칸이 없다. 칸에 든 타일을 먼저 빼라.'); return; }
    t.slots[empty] = tid; t.tray = t.tray.filter((x) => x !== tid); t.held = null;
    SFX.tile(); refreshAnswerArea(q);
  }
  function onTileSlot(q, i) {
    const t = ui.tile;
    if (t.slots[i] == null) {
      if (t.held != null) {
        t.slots[i] = t.slots[t.held]; t.slots[t.held] = null; t.held = null;
        SFX.tile(); refreshAnswerArea(q);
      } else toast('먼저 트레이의 타일을 탭해 끼워라.');
      return;
    }
    if (t.held == null) { t.held = i; SFX.pick(); refreshAnswerArea(q); return; }
    if (t.held === i) { t.tray.push(t.slots[i]); t.slots[i] = null; t.held = null; SFX.pick(); refreshAnswerArea(q); return; }
    const a = t.held, b = i;
    const tmp = t.slots[a]; t.slots[a] = t.slots[b]; t.slots[b] = tmp;
    t.held = null; SFX.tile(); refreshAnswerArea(q);
  }

  /* ----- 전화 키패드 (a1q6) ----- */
  function keypadHTML(q) {
    const keys = ['1', '2', '3', '4', '5', '6', '7', '8', '9', '*', '0', '#'];
    return `<div class="phone" id="phonePad">
      <div class="phone-display" aria-live="polite">
        <span class="pad-label">국제전화 · 국가번호를 이어 눌러라</span>
        <span class="pad-digits" id="padDigits">${ui.pad ? esc(ui.pad) : '<span class="pad-ph">번호를 눌러라</span>'}</span>
      </div>
      <div class="keypad" role="group" aria-label="전화 키패드">${keys.map((k) => `<button type="button" class="key" data-key="${k}" aria-label="${k}">${k}</button>`).join('')}</div>
      <div class="pad-actions">
        <button type="button" class="btn btn-sm" id="btnPadDel" data-key="del">⌫ 지우기</button>
        <button class="btn btn-primary" id="btnSubmit" type="button">📞 통화</button>
        <button type="button" class="btn btn-sm" id="btnPadClear" data-key="clear">전체 지우기</button>
      </div>
      <p class="muted small">키를 누를 때마다 실제 전화기처럼 서로 다른 DTMF 신호음이 난다. 통화 버튼을 누르면 연결음이 흐른다.</p>
    </div>`;
  }
  function updatePadDisplay() {
    const el = $('#padDigits'); if (!el) return;
    el.innerHTML = ui.pad ? esc(ui.pad) : '<span class="pad-ph">번호를 눌러라</span>';
  }

  /* ----- 수요·공급 곡선 이동 그래프 (a2q6 1단계) ----- */
  function graphState(q) {
    if (!state.graph || typeof state.graph !== 'object') state.graph = {};
    let g = state.graph[q.id];
    if (!g || typeof g.d !== 'number' || typeof g.s !== 'number') { g = { d: 0, s: 0, solved: false }; state.graph[q.id] = g; }
    return g;
  }
  function graphSolved(q) { const g = graphState(q); return !!(g.solved || teacherUnlocked); }
  function graphEquil(d, s) { return { q: 5 + 0.5 * (s - d), p: 5 - 0.4 * s + 1.2 * d }; }
  function graphQuizHTML(q) {
    const g = graphState(q);
    const X = (Q) => (46 + Q * 30).toFixed(1);
    const Y = (P) => (212 - P * 18.8).toFixed(1);
    const poly = (fn) => { const pts = []; for (let Q = 0; Q <= 10.001; Q += 0.1) { const P = fn(Q); if (P >= -0.001 && P <= 10.001) pts.push(X(Q) + ',' + Y(Math.max(0, Math.min(10, P)))); } return pts.join(' '); };
    const dFn = (Q) => 9 - 0.8 * (Q - g.d);
    const sFn = (Q) => 1 + 0.8 * (Q - g.s);
    const eq = graphEquil(g.d, g.s);
    const base = graphEquil(0, 0);
    const dP = eq.p - base.p, dQ = eq.q - base.q;
    const arrow = (v) => (v > 0.05 ? '▲' : (v < -0.05 ? '▼' : '–'));
    const cls = (v) => (v > 0.05 ? 'up' : (v < -0.05 ? 'down' : 'flat'));
    const shiftLabel = (v) => (v < 0 ? '← 왼쪽 · 감소' : (v > 0 ? '증가 · 오른쪽 →' : '원래'));
    const optBtns = (which) => [[-2, '← 왼쪽(감소)'], [0, '원래'], [2, '→ 오른쪽(증가)']].map(([v, lab]) =>
      `<button type="button" class="gq-btn${(which === 'D' ? g.d : g.s) === v ? ' on' : ''}" data-gq="${which}" data-gqv="${v}" aria-pressed="${(which === 'D' ? g.d : g.s) === v}">${lab}</button>`).join('');
    const sx = X(eq.q), sy = Y(eq.p);
    return `<div class="gq-wrap" id="graphQuiz">
      <div class="gq-head"><span class="kicker">1단계 · 수요·공급 곡선 이동</span><span class="muted small">곡선을 움직이면 교차점(가격·거래량)이 실시간으로 움직인다</span></div>
      <p class="gq-scenario" id="gqScenario">${esc(q.graphQuiz.scenario || '')}</p>
      <div class="gq-svg-holder">
        <svg class="gq-svg" id="gqSvg" viewBox="0 0 360 236" role="img" aria-label="수요·공급 곡선 그래프 — 균형 가격 ${eq.p.toFixed(1)}, 균형 거래량 ${eq.q.toFixed(1)}">
          <defs><clipPath id="gqClip"><rect x="44" y="14" width="308" height="204"/></clipPath></defs>
          <rect x="44" y="14" width="308" height="204" fill="#0a0f18" stroke="#1c2638"/>
          <line x1="46" y1="212" x2="350" y2="212" stroke="#5a6884" stroke-width="1.6"/>
          <line x1="46" y1="212" x2="46" y2="16" stroke="#5a6884" stroke-width="1.6"/>
          <polygon points="350,212 344,209 344,215" fill="#5a6884"/><polygon points="46,16 43,22 49,22" fill="#5a6884"/>
          <text x="352" y="229" class="gq-axis" text-anchor="end">거래량 Q</text>
          <text x="50" y="24" class="gq-axis" text-anchor="start">가격 P</text>
          <g clip-path="url(#gqClip)">
            <polyline id="gqD" class="gq-line d" points="${poly(dFn)}"/>
            <polyline id="gqS" class="gq-line s" points="${poly(sFn)}"/>
            <line x1="${X(base.q)}" y1="${Y(base.p)}" x2="${sx}" y2="${sy}" class="gq-move"/>
          </g>
          <circle cx="${X(base.q)}" cy="${Y(base.p)}" r="3.2" class="gq-base"/>
          <line x1="46" y1="${sy}" x2="${sx}" y2="${sy}" class="gq-dash"/>
          <line x1="${sx}" y1="${sy}" x2="${sx}" y2="212" class="gq-dash"/>
          <circle id="gqDot" cx="${sx}" cy="${sy}" r="5.4" class="gq-dot"/>
          <text id="gqPLab" x="50" y="${(Number(sy) - 6).toFixed(1)}" class="gq-lab p">P ${eq.p.toFixed(1)}</text>
          <text id="gqQLab" x="${sx}" y="207" class="gq-lab q" text-anchor="middle">Q ${eq.q.toFixed(1)}</text>
          <text x="330" y="30" class="gq-tag d" text-anchor="end">D 수요</text>
          <text x="52" y="196" class="gq-tag s" text-anchor="start">S 공급</text>
        </svg>
      </div>
      <div class="gq-readout">
        <span class="gq-chip ${cls(dP)}" id="gqPrice">균형 가격 ${base.p.toFixed(1)} → <b>${eq.p.toFixed(1)}</b> ${arrow(dP)}</span>
        <span class="gq-chip ${cls(dQ)}" id="gqQty">균형 거래량 ${base.q.toFixed(1)} → <b>${eq.q.toFixed(1)}</b> ${arrow(dQ)}</span>
      </div>
      <div class="gq-ctl"><span class="gq-name d">수요 곡선 D <b id="gqDState">${shiftLabel(g.d)}</b></span><div class="gq-btns" role="group" aria-label="수요 곡선 이동">${optBtns('D')}</div></div>
      <div class="gq-ctl"><span class="gq-name s">공급 곡선 S <b id="gqSState">${shiftLabel(g.s)}</b></span><div class="gq-btns" role="group" aria-label="공급 곡선 이동">${optBtns('S')}</div></div>
      <div class="row"><button type="button" class="btn btn-primary" id="btnGraphCheck">확인 — 이동 방향 맞히기</button></div>
      <p class="muted small">수요 곡선과 공급 곡선을 각각 ← 왼쪽(감소) · 원래 · → 오른쪽(증가) 중 하나로 옮긴 뒤 [확인]을 누르면 잠겨 있던 단서와 실제 문제가 열린다.</p>
    </div>`;
  }
  function graphCheck(q) {
    const g = graphState(q); if (g.solved) return;
    const G = q.graphQuiz;
    const okD = hashAnswer('D' + g.d) === G.hashD;
    const okS = hashAnswer('S' + g.s) === G.hashS;
    const okAll = hashAnswer('D' + g.d + 'S' + g.s) === G.hash;
    if (okAll && okD && okS) {
      g.solved = true; save();
      SFX.correct();
      render();
      toast('✅ 그래프 이동 성공! 잠겨 있던 단서와 실제 문제가 열렸다.');
      return;
    }
    SFX.wrong();
    let msg;
    if (!okD && !okS) msg = '수요 곡선(D)과 공급 곡선(S)의 이동이 모두 맞지 않는다. 생산 비용이 변했을 때 어느 곡선이 먼저 움직이는지, 그 방향은 어느 쪽인지 다시 따져 보라.';
    else if (!okD) msg = '공급 곡선(S) 쪽은 맞다! 틀린 곳은 ‘수요 곡선(D)’뿐이다 — 소비자의 수요에 영향을 주는 요인(소득·취향·인구 등)이 바뀌었는지 확인하라.';
    else msg = '수요 곡선(D) 쪽은 맞다! 틀린 곳은 ‘공급 곡선(S)’뿐이다 — 생산 비용이 오르면 공급자는 같은 가격에 더 팔려 할지 덜 팔려 할지 다시 생각하라.';
    showFeedback('bad', msg);
  }

  /* ----- 국내 총생산(GDP) 의미 매칭 (a2q6 2단계) ----- */
  function gdpHTML(q) {
    const G = q.gdpMatch;
    const cur = ui.gdp || (ui.gdp = Array(G.desc.length).fill(null));
    const used = cur.filter((v) => v != null);
    const cards = G.desc.map((d, i) => {
      const p = cur[i];
      const t = p == null ? '' : G.titles[G.order[p]];
      return `<div class="gdp-card" data-gdp-card="${i}">
        <button type="button" class="gdp-slot${t ? ' filled' : ''}" data-gdp-slot="${i}" aria-label="${i + 1}번 설명의 제목 칸 — ${t ? esc(t) : '비어 있음'}">
          <span class="gdp-num" aria-hidden="true">${i + 1}</span><b class="gdp-title">${t ? esc(t) : '제목을 꽂으세요'}</b>
        </button>
        <p class="gdp-desc">${esc(d)}</p>
      </div>`;
    }).join('');
    const chips = G.order.map((tid, p) => {
      const isUsed = used.includes(p), isPick = ui.gdpPick === p;
      return `<button type="button" class="gdp-chip${isUsed ? ' used' : ''}${isPick ? ' picked' : ''}" data-gdp-chip="${p}" aria-pressed="${isPick}">${esc(G.titles[tid])}</button>`;
    }).join('');
    return `<div class="gdp-wrap" id="gdpWrap">
      <div class="gdp-head"><span class="kicker">국내 총생산(GDP)의 의미 — 제목 붙이기</span><span class="muted small">제목 칩을 탭한 뒤 빈 칸을 탭해 꽂기 · 채운 칸을 탭하면 뺍니다</span></div>
      <div class="gdp-cards">${cards}</div>
      <div class="gdp-tray" id="gdpTray" role="group" aria-label="제목 칩">${chips}</div>
      <div class="row"><button type="button" class="btn btn-sm" id="btnGdpReset">처음부터 ↺</button><button type="button" class="btn btn-primary" id="btnSubmit">확인 — 제목 확인</button></div>
      <p class="muted small">제목 칩을 골라 다섯 설명 카드의 빈 칸에 하나씩 꽂아라. 다 채우면 [확인]을 누른다. 틀리면 맞지 않는 칸의 번호만 알려 준다.</p>
    </div>`;
  }

  /* ----- 급식표 클릭 격자 (a2q4) ----- */
  function lunchFresh(q) {
    return { picked: [], decoy: [], digits: Array.from({ length: (q.lunch && q.lunch.digits) || 4 }, () => 0) };
  }
  function lunchHTML(q) {
    const L = q.lunch; const st = ui.lunch || lunchFresh(q);
    const legend = (L.legend || []).map((g) => `<span class="lg c-${esc(g.c)}">${esc(g.name)}</span>`).join('');
    const grid = L.menu.map((col, di) => `<div class="lunch-day">
        <div class="d-hd">${esc(L.days[di])}요일</div>
        ${col.map((item, ii) => {
          if (!item.hl) return `<div class="lunch-item">${esc(item.t)}</div>`;
          const id = di + '-' + ii;
          const pos = item.t.indexOf(item.hl);
          const pre = item.t.slice(0, pos), post = item.t.slice(pos + item.hl.length);
          const picked = st.picked.includes(id), decoy = st.decoy.includes(id);
          return `<div class="lunch-item">${esc(pre)}<button type="button" class="lunch-chip c-${esc(item.color)}${picked ? ' picked' : ''}${decoy ? ' decoy' : ''}" data-lunch="${id}" aria-pressed="${picked ? 'true' : 'false'}" aria-label="${esc(item.t)}의 ${esc(item.hl)} — 색 확인">${esc(item.hl)}</button>${esc(post)}</div>`;
        }).join('')}
      </div>`).join('');
    const sorted = st.picked.slice().sort((a, b) => {
      const [ad, ai] = a.split('-').map(Number), [bd, bi] = b.split('-').map(Number);
      return ad - bd || ai - bi;
    });
    const pickedSlots = Array.from({ length: 4 }, (_, k) => {
      const id = sorted[k];
      if (!id) return `<span class="lunch-pslot">·</span>`;
      const [di, ii] = id.split('-').map(Number);
      const cell = L.menu[di][ii];
      return `<span class="lunch-pslot on c-${esc(cell.color)}"><small>${esc(L.days[di])}</small>${esc(cell.hl)}</span>`;
    }).join('');
    const digits = st.digits;
    const dial = `<div class="dial mini" id="lunchDial">${digits.map((v, i) => `
      <div class="wheel">
        <button type="button" data-linc="${i}" data-d="1" aria-label="${i + 1}번째 자리 올리기">▲</button>
        <div class="digit" data-ldigit="${i}" role="button" tabindex="0" aria-label="${i + 1}번째 자리 숫자 ${v} — 누르면 +1">${v}</div>
        <button type="button" data-linc="${i}" data-d="-1" aria-label="${i + 1}번째 자리 내리기">▼</button>
      </div>`).join('')}</div>`;
    return `<div class="lunch-wrap" id="lunchWrap">
      <div class="lunch-legend">${legend}<span class="muted small" style="align-self:center">기호가 붙은 칸(노랑 ●·초록 ▲)만 탭해 월→금 순으로 모아라. × 표시(분홍·파랑)는 덫이다.</span></div>
      <div class="lunch-grid" role="group" aria-label="주간 급식표">${grid}</div>
      <div class="lunch-picked" id="lunchPicked"><span class="muted small">읽은 글자</span>${pickedSlots}</div>
      ${dial}
      <div class="row"><button class="btn btn-sm" id="btnLunchReset" type="button">고른 글자 비우기 ↻</button><button class="btn btn-primary" id="btnSubmit" type="button">잠금 해제</button></div>
    </div>`;
  }

  /* ----- 낱말 카드 조립 (구 a1q8 · 2026-12-29 spotDiff로 교체 후 미사용) ----- */
  /* ----- 조각 퍼즐 (탭 교환 퍼즐 — 현재 a2q3 4×4 전용 · a1q8은 spotDiff) ----- */
  function jigsawState(q) {
    const jg = q.jigsaw; if (!jg) return null;
    const n = (jg.cols || 3) * (jg.rows || 3);
    if (!state.jigsaw || typeof state.jigsaw !== 'object') state.jigsaw = {};
    let js = state.jigsaw[q.id];
    if (!js || !Array.isArray(js.order) || js.order.length !== n) {
      const base = Array.from({ length: n }, (_, i) => i);
      const ord = Array.isArray(jg.scramble) && jg.scramble.length === n ? jg.scramble.slice() : base;
      js = { order: ord, solved: false };
      state.jigsaw[q.id] = js;
    }
    return js;
  }
  function jigsawIsSolved(q) {
    const js = jigsawState(q); if (!js) return true;
    return !!(js.solved || js.order.every((v, i) => v === i));
  }
  function jigsawTilesHTML(q) {
    const jg = q.jigsaw, js = jigsawState(q), cols = jg.cols || 3, rows = jg.rows || 3;
    const solved = jigsawIsSolved(q);
    return js.order.map((piece, pos) => {
      const c = piece % cols, r = Math.floor(piece / cols);
      const picked = ui.jigsawPicked === pos;
      const px = cols > 1 ? (c / (cols - 1)) * 100 : 0;
      const py = rows > 1 ? (r / (rows - 1)) * 100 : 0;
      return `<button type="button" class="jigsaw-tile${picked ? ' picked' : ''}${solved ? ' done' : ''}" data-jpos="${pos}" data-piece="${piece}" style="background-image:url('${esc(jg.img)}');background-position:${px}% ${py}%" aria-label="엽서 조각 ${pos + 1}번 자리${picked ? ' — 선택됨' : ''}${solved ? ' — 복원됨' : ''}" aria-pressed="${picked ? 'true' : 'false'}"${solved ? ' tabindex="-1"' : ''}></button>`;
    }).join('');
  }
  function jigsawHTML(q) {
    const jg = q.jigsaw; if (!jg) return '';
    const js = jigsawState(q), cols = jg.cols || 3, rows = jg.rows || 3;
    const solved = jigsawIsSolved(q);
    const placedOk = js.order.filter((v, i) => v === i).length;
    const isPostcard = q.inputType === 'wordcards' || q.inputType === 'jigsaw';
    const isJigOnly = q.inputType === 'jigsaw';
    return `<div class="jigsaw-wrap" id="jigsawWrap">
      <div class="jigsaw-head"><span class="kicker">${isJigOnly ? '조각난' : '1단계 · 조각난'} ${isPostcard ? '엽서' : '사진'} 복원</span><span class="muted small">두 조각을 차례로 탭하면 자리가 바뀝니다 · ${cols}×${rows} (${cols * rows}조각)</span></div>
      <div class="jigsaw-grid cols-${cols}${solved ? ' solved' : ''}" id="jigsawGrid" style="--jc:${cols};--jr:${rows};--ja:${Number(jg.aspect) || (cols === 4 ? 0.571 : 1.5)}" role="group" aria-label="조각 그림 퍼즐 ${rows}행 ${cols}열">${jigsawTilesHTML(q)}</div>
      ${solved
        ? (isJigOnly ? '<div class="jigsaw-done" id="jigsawDone" role="status"><b>✅ 엽서 복원 완료! 다음 단서로 이동합니다.</b></div>' : (isPostcard ? '<div class="jigsaw-done" id="jigsawDone" role="status"><b>✅ 엽서 복원 완료!</b> 아래 26장 낱말 카드에서 단서를 완성하라.</div>' : ''))
        : `<div class="jigsaw-foot"><span class="muted small" id="jigsawStatus">맞춘 조각 ${placedOk} / ${cols * rows} — 전부 복원하면 ${isJigOnly ? '엽서 복원 완료 화면' : (isPostcard ? '낱말 카드' : '선명한 사진과 정답 입력란')}이 열립니다.</span><button type="button" class="btn btn-sm" id="btnJigsawShuffle">조각 다시 섞기 ↻</button></div>`}
    </div>`;
  }
  // 완성된 원본 사진 + 확대 보기 (a2q3 등 텍스트형 문항)
  function jigsawDoneHTML(q) {
    const jg = q.jigsaw; if (!jg) return '';
    return `<div class="jigsaw-done-wrap" id="jigsawDoneWrap">
      <figure class="clue jigsaw-photo" style="margin:0">
        <button class="zoom" type="button" data-jigsaw-zoom="1" aria-label="완성 사진 크게 보기: ${esc(jg.alt || '')}">
          <img src="${esc(jg.img)}" alt="${esc(jg.alt || '')}" decoding="async">
        </button>
        <figcaption class="clue-cap"><span>${esc(jg.title || '복원 완성 사진')} — 복원 완료!</span><span class="zoom-pill">탭해서 확대</span></figcaption>
      </figure>
    </div>`;
  }
  function rerenderJigsaw(q, swapped) {
    const grid = $('#jigsawGrid'); if (!grid) return;
    const before = {};
    $$('.jigsaw-tile', grid).forEach((el) => { before[el.dataset.piece] = el.getBoundingClientRect(); });
    grid.innerHTML = jigsawTilesHTML(q);
    $$('.jigsaw-tile', grid).forEach((el) => {
      const b = before[el.dataset.piece]; if (!b) return;
      const a = el.getBoundingClientRect();
      const dx = b.left - a.left, dy = b.top - a.top;
      if (Math.abs(dx) > 0.5 || Math.abs(dy) > 0.5) {
        el.style.transition = 'none'; el.style.transform = `translate(${dx}px, ${dy}px)`; void el.offsetWidth;
        el.style.transition = ''; el.style.transform = '';
        if (swapped && swapped.includes(Number(el.dataset.jpos))) el.classList.add('is-swapped');
      }
    });
    const st = $('#jigsawStatus'); if (st) st.textContent = `맞춘 조각 ${jigsawState(q).order.filter((v, i) => v === i).length} / ${jigsawState(q).order.length} — 조각을 모두 맞추면 ${q.inputType === 'jigsaw' ? '엽서가 복원됩니다.' : (q.inputType === 'wordcards' ? '낱말 카드가 열립니다.' : '정답 입력란이 열립니다.')}`;
    window.setTimeout(() => { $$('.jigsaw-tile.is-swapped', grid).forEach((x) => x.classList.remove('is-swapped')); }, 520);
  }
  function onJigsawTile(q, pos) {
    const js = jigsawState(q); if (!js || jigsawIsSolved(q)) return;
    if (ui.jigsawPicked == null) { ui.jigsawPicked = pos; SFX.pick(); rerenderJigsaw(q); return; }
    if (ui.jigsawPicked === pos) { ui.jigsawPicked = null; SFX.click(); rerenderJigsaw(q); return; }
    const a = ui.jigsawPicked, b = pos;
    const t = js.order[a]; js.order[a] = js.order[b]; js.order[b] = t;
    ui.jigsawPicked = null;
    SFX.tile();
    if (js.order.every((v, i) => v === i)) {
      js.solved = true; save();
      SFX.correct();
      if (q.inputType === 'wordcards') {
        refreshAnswerArea(q);
        toast('✅ 엽서 복원 완료! 이제 26장 낱말 카드에서 단서를 완성하라.');
      } else if (q.inputType === 'jigsaw') {
        // 엽서 복원 단일 단계(a1q8): 복원 즉시 문제 완료 처리 → 완료 화면 + ‘다음 문제 →’
        ui.solved = true; ui.lastFeedback = null;
        state.solvedAt[q.id] = Date.now();
        state.cleared[state.act] = Math.max(state.cleared[state.act] || 0, state.q + 1);
        save();
        SFX.unlock();
        render();
        playSolveFx();
        toast('✅ 엽서 복원 완료! 다음 단서로 이동합니다.');
      } else {
        // 텍스트형(a2q3): render()로 화면을 다시 그려 새로 열린 정답 입력란·제출 버튼에 이벤트를 다시 묶는다
        render();
        toast('✅ 사진 복원 완료! 선명한 원본과 정답 입력란이 열렸다.');
        window.setTimeout(() => { try { openLightbox(q.jigsaw.img, q.jigsaw.alt || '', (q.jigsaw.title || '복원 완성 사진') + ' — 복원 완료!'); } catch (e) {} }, 420);
      }
    } else {
      save(); rerenderJigsaw(q, [a, b]);
    }
  }
  function resetJigsaw(q) {
    const js = jigsawState(q); if (!js) return;
    const jg = q.jigsaw;
    js.order = Array.isArray(jg.scramble) ? jg.scramble.slice() : js.order.map((_, i) => i);
    js.solved = false; ui.jigsawPicked = null; save(); SFX.click(); refreshAnswerArea(q);
  }

  /* ----- 낱말 카드 조립 (a1q8) ----- */
  function wordcardsFresh(q) {
    return {
      placed: q.words.map((w) => Array(w.slots).fill(null)),
      code: Array(q.codeSlots || 3).fill(null),
      tray: q.cards.map((_, i) => i),
      picked: null
    };
  }
  function wordGet(w, ref) {
    const p = ref.split(':');
    return p[0] === 'c' ? w.code[Number(p[1])] : w.placed[Number(p[1])][Number(p[2])];
  }
  function wordSet(w, ref, val) {
    const p = ref.split(':');
    if (p[0] === 'c') w.code[Number(p[1])] = val;
    else w.placed[Number(p[1])][Number(p[2])] = val;
  }
  function wordSlotHTML(q, w, ref, extra) {
    const ci = wordGet(w, ref);
    const isPickedFrom = w.picked && w.picked.from && w.picked.from.ref === ref;
    return `<button type="button" class="word-slot${ci != null ? ' filled' : ''}${isPickedFrom ? ' held' : ''}" data-wslot="${ref}" aria-label="${ci != null ? '카드 ' + esc(q.cards[ci]) : '빈칸'}${extra ? ', ' + esc(extra) : ''}">${ci != null ? esc(q.cards[ci]) : ''}</button>`;
  }
  function wordcardsHTML(q) {
    const jig = q.jigsaw ? jigsawHTML(q) : '';
    if (q.jigsaw && !jigsawIsSolved(q)) {
      return `<div class="wordcards-wrap" id="wordcardsWrap">${jig}
        <div class="stage-locked" id="stageLocked"><span aria-hidden="true">🔒</span> 엽서를 먼저 복원하면 아래 26장 낱말 카드가 열립니다.</div>
      </div>`;
    }
    const w = ui.words || wordcardsFresh(q);
    const wordsHtml = q.words.map((word, wi) => `<div class="word-row">
        <div class="word-main"><span class="word-no">${esc(word.label)}</span><span class="word-blanks">${Array.from({ length: word.slots }, (_, si) => wordSlotHTML(q, w, 'w:' + wi + ':' + si, word.label + ' ' + (si + 1) + '번째 칸')).join('')}</span>${word.suffix ? `<span class="word-suffix">${esc(word.suffix)}</span>` : ''}</div>
        <div class="word-clue">${esc(word.clue)}</div>
      </div>`).join('');
    const codeHtml = `<div class="word-row code-row">
        <div class="word-main"><span class="word-no amber">암호</span><span class="word-blanks">${w.code.map((_, k) => wordSlotHTML(q, w, 'c:' + k, '암호 ' + (k + 1) + '번째 칸')).join('')}</span><span class="muted small">← 남은 카드로 완성</span></div>
      </div>`;
    // 카드를 집어도 나머지 카드가 재배열되지 않도록 26장을 항상 제자리에 둔다.
    // 이미 쓰인 카드는 자리를 지키되 흐리게(사용됨) 표시하고 누를 수 없게 한다.
    const tray = q.cards.map((ch, ci) => {
      const inTray = w.tray.includes(ci);
      const held = !!(w.picked && w.picked.card === ci);
      const used = !inTray && !held;
      if (used) return `<button type="button" class="tile word-card used" data-wcard="${ci}" aria-label="글자 카드 ${esc(ch)} — 이미 사용함" disabled tabindex="-1">${esc(ch)}</button>`;
      return `<button type="button" class="tile word-card${held ? ' held' : ''}" data-wcard="${ci}" aria-label="글자 카드 ${esc(ch)}" aria-pressed="${held ? 'true' : 'false'}">${esc(ch)}</button>`;
    }).join('');
    const handTxt = w.picked ? `<span class="word-hand">든 카드: <b>${esc(q.cards[w.picked.card])}</b> — 놓을 칸을 탭하라</span>` : `<span class="word-hand idle">카드를 고르면 여기에 표시된다</span>`;
    return `<div class="wordcards-wrap" id="wordcardsWrap">
      ${jig}
      ${q.jigsaw ? '<div class="stage-title" id="stage2Title"><span class="kicker">2단계 · 26장 낱말 카드</span></div>' : ''}
      <div class="word-list">${wordsHtml}${codeHtml}</div>
      <div class="word-tray" id="wordTray" aria-label="글자 카드 ${q.cards.length}장">${tray}</div>
      <div class="word-hand-wrap" id="wordHand" aria-live="polite">${handTxt}</div>
      <div class="row"><button type="button" class="btn btn-sm" id="btnWordUndo">⌫ 마지막 카드 빼기</button><button type="button" class="btn btn-sm" id="btnWordReset">모두 되돌리기 ↻</button><button class="btn btn-primary" id="btnSubmit" type="button">잠금 해제</button></div>
      <p class="muted small">트레이의 글자 카드를 탭해 고른 뒤 빈칸을 탭하면 꽂힌다. 칸의 카드를 탭하면 다시 집어 올릴 수 있다.</p>
    </div>`;
  }
  function onWordCard(q, ci) {
    const w = ui.words;
    if (!w.tray.includes(ci)) return;
    if (w.picked && w.picked.from === 'tray' && w.picked.card === ci) { w.picked = null; SFX.pick(); refreshAnswerArea(q); return; }
    if (w.picked && w.picked.from !== 'tray') w.tray.push(w.picked.card);
    w.picked = { card: ci, from: 'tray' };
    SFX.pick(); refreshAnswerArea(q);
  }
  function onWordSlot(q, ref) {
    const w = ui.words;
    const cur = wordGet(w, ref);
    if (!w.picked) {
      if (cur == null) { toast('먼저 글자 카드를 탭해 골라라.'); return; }
      wordSet(w, ref, null);
      w.picked = { card: cur, from: { ref } };
      SFX.pick(); refreshAnswerArea(q); return;
    }
    if (w.picked.from === 'tray') {
      if (cur != null) w.tray.push(cur);
      wordSet(w, ref, w.picked.card);
      w.tray = w.tray.filter((x) => x !== w.picked.card);
      w.picked = null; SFX.tile(); refreshAnswerArea(q);
    } else {
      const fromRef = w.picked.from.ref;
      if (fromRef === ref) { wordSet(w, ref, w.picked.card); w.picked = null; SFX.tile(); refreshAnswerArea(q); return; }
      wordSet(w, fromRef, cur != null ? cur : null);
      wordSet(w, ref, w.picked.card);
      w.picked = null; SFX.tile(); refreshAnswerArea(q);
    }
  }
  function wordUndo(q) {
    const w = ui.words;
    if (w.picked) {
      if (w.picked.from === 'tray') w.picked = null;
      else { w.tray.push(w.picked.card); w.picked = null; }
      SFX.pick(); refreshAnswerArea(q); return;
    }
    for (let k = w.code.length - 1; k >= 0; k--) {
      const ref = 'c:' + k, v = wordGet(w, ref);
      if (v != null) { wordSet(w, ref, null); w.tray.push(v); SFX.pick(); refreshAnswerArea(q); return; }
    }
    for (let wi = q.words.length - 1; wi >= 0; wi--) {
      for (let si = q.words[wi].slots - 1; si >= 0; si--) {
        const ref = 'w:' + wi + ':' + si, v = wordGet(w, ref);
        if (v != null) { wordSet(w, ref, null); w.tray.push(v); SFX.pick(); refreshAnswerArea(q); return; }
      }
    }
    toast('뺄 카드가 없다.');
  }

  /* ----- 틀린그림찾기: 조작된 엽서 (a1q8) — 실사 엽서 원본과 조작본을 비교해 달라진 5곳 찾기 ----- */
  function spotSpots(q) {
    const sd = q.spotDiff; if (!sd) return [];
    if (Array.isArray(sd._spots)) return sd._spots;
    let arr = [];
    try { arr = JSON.parse(decryptText('spotdiff|' + q.id, sd.spotsEnc || '') || '[]'); } catch (e) { arr = []; }
    if (!Array.isArray(arr)) arr = [];
    sd._spots = arr;
    return arr;
  }
  function spotState(q) {
    const n = spotSpots(q).length;
    if (!state.spotFound || typeof state.spotFound !== 'object') state.spotFound = {};
    let arr = state.spotFound[q.id];
    if (!Array.isArray(arr) || arr.length !== n) { arr = Array(n).fill(false); state.spotFound[q.id] = arr; }
    return arr;
  }
  function spotFoundCount(q) { return spotState(q).filter(Boolean).length; }
  function spotMarkersHTML(q) {
    const found = spotState(q), spots = spotSpots(q);
    return spots.map((s, i) => `<span class="sd-mark${found[i] ? ' on' : ''}" data-sd-mark="${i}" style="left:${(s.x * 100).toFixed(2)}%;top:${(s.y * 100).toFixed(2)}%;width:${(s.r * 200).toFixed(2)}%"><b>${i + 1}</b></span>`).join('');
  }
  function spotPaneHTML(q, side) {
    const sd = q.spotDiff, isOrig = side === 'orig';
    return `<figure class="sd-pane sd-${side}">
      <div class="sd-frame" data-sd-side="${side}" id="sdFrame-${side}" aria-label="${isOrig ? '원본 엽서' : '조작된 엽서'} — 두 장을 비교해 달라진 자리를 누르면 양쪽에 표시된다">
        <img src="${esc(isOrig ? sd.orig : sd.fake)}" alt="${esc(sd.alt || '')}" draggable="false" decoding="async">
        ${spotMarkersHTML(q)}
      </div>
      <figcaption class="sd-cap"><span class="sd-tag${isOrig ? '' : ' fake'}">${isOrig ? '원본' : '조작본'}</span>${esc(isOrig ? (sd.origCaption || '원본 엽서') : (sd.fakeCaption || '조작된 엽서'))}</figcaption>
    </figure>`;
  }
  function spotDiffHTML(q) {
    const sd = q.spotDiff; if (!sd) return '';
    const spots = spotSpots(q), found = spotState(q), got = found.filter(Boolean).length, n = spots.length;
    const zoomOn = !!ui.sdZoom;
    const pips = spots.map((_, i) => `<span class="sd-pip${found[i] ? ' on' : ''}">${i + 1}</span>`).join('');
    return `<div class="sd-wrap${zoomOn ? ' zoomed' : ''}" id="sdWrap">
      <div class="sd-hud">
        <span class="sd-count" id="sdCount" role="status" aria-live="polite">찾은 곳 <b>${got}</b> / ${n}</span>
        <span class="sd-pips" id="sdPips" aria-hidden="true">${pips}</span>
        <span class="sd-tools">
          <button type="button" class="btn btn-sm sd-zoom-btn${zoomOn ? ' is-on' : ''}" id="btnSdZoom" aria-pressed="${zoomOn ? 'true' : 'false'}">🔍 ${zoomOn ? '확대 끄기' : '확대 보기'}</button>
          <button type="button" class="btn btn-sm" data-sd-big="orig">원본 크게</button>
          <button type="button" class="btn btn-sm" data-sd-big="fake">조작본 크게</button>
        </span>
      </div>
      ${zoomOn ? '<p class="sd-zoom-note" id="sdZoomNote">🔍 확대 중 — 사진을 좌우로 밀어(스크롤) 둘러보며 비교하세요.</p>' : ''}
      <div class="sd-pair" id="sdPair">
        ${spotPaneHTML(q, 'orig')}
        ${spotPaneHTML(q, 'fake')}
      </div>
      <p class="sd-help">두 사진 중 <b>어느 쪽이든</b> 달라진 자리를 누르면 양쪽 엽서의 같은 자리에 붉은 원과 번호가 찍힌다. 잘못 눌러도 가볍게 흔들릴 뿐 횟수 제한은 없다. 🔍 <b>확대 보기</b>로 세부를 키워 비교하고, <b>원본 크게·조작본 크게</b>로 한 장씩 전체 화면에 키워 볼 수도 있다.</p>
      <div class="sd-teacher">
        <label class="muted small" for="sdTeacherInput">교사 확인용 코드</label>
        <div class="row"><input class="input" id="sdTeacherInput" type="password" inputmode="numeric" maxlength="6" autocomplete="off" placeholder="교사용 코드" aria-label="교사 확인용 코드"><button class="btn btn-sm" id="btnSpotTeacher" type="button">확인</button></div>
      </div>
    </div>`;
  }
  function spotSolvedHTML(q) {
    const spots = spotSpots(q);
    const rows = spots.map((s, i) => `<li><b>${i + 1}</b><span>${esc(s.label || '')}</span></li>`).join('');
    return `<div class="stack" style="gap:12px">
      <div class="feedback good show" id="spotComplete" style="font-size:17px">
        <span aria-hidden="true">🔎</span>
        <div><b>조작된 5곳을 모두 찾았다!</b><br><span class="dim small">원본과 달라진 다섯 곳에 붉은 원이 찍혔다. 납치범이 바꾼 곳은 다음과 같다.</span></div>
      </div>
      <ol class="sd-summary" id="sdSummary">${rows}</ol>
      <div class="row"><button class="btn btn-primary" id="btnNext" type="button">다음 문제 →</button></div>
      ${spotDiffHTML(q)}
    </div>`;
  }
  function updateSpotDom(q) {
    const found = spotState(q), spots = spotSpots(q), got = found.filter(Boolean).length;
    $$('.sd-mark', screen).forEach((el) => el.classList.toggle('on', !!found[Number(el.dataset.sdMark)]));
    const c = $('#sdCount'); if (c) c.innerHTML = `찾은 곳 <b>${got}</b> / ${spots.length}`;
    $$('#sdPips .sd-pip', screen).forEach((el, i) => el.classList.toggle('on', !!found[i]));
  }
  let sdLastMiss = 0;
  function onSpotTap(q, act, frame, ev) {
    if (ui.solved) return;
    const sd = q.spotDiff; if (!sd) return;
    const spots = spotSpots(q), found = spotState(q); if (!spots.length) return;
    const r = frame.getBoundingClientRect();
    if (!r.width || !r.height) return;
    const nx = (ev.clientX - r.left) / r.width, ny = (ev.clientY - r.top) / r.height;
    if (nx < 0 || nx > 1 || ny < 0 || ny > 1) return;
    const ar = (sd.h && sd.w) ? (sd.h / sd.w) : (r.height / r.width);
    let hit = -1, best = 1e9;
    for (let i = 0; i < spots.length; i++) {
      if (found[i]) continue;
      const s = spots[i];
      const dx = nx - s.x, dy = (ny - s.y) * ar;
      const d2 = dx * dx + dy * dy;
      if (d2 <= s.r * s.r && d2 < best) { best = d2; hit = i; }
    }
    if (hit >= 0) {
      found[hit] = true;
      save();
      const got = found.filter(Boolean).length;
      updateSpotDom(q);
      if (got >= spots.length) {
        ui.solved = true; ui.lastFeedback = null;
        state.solvedAt[q.id] = Date.now();
        state.cleared[state.act] = Math.max(state.cleared[state.act] || 0, state.q + 1);
        if (state.q + 1 >= act.questions.length && state.act === DATA.acts.length - 1) state.endedAt = Date.now();
        save();
        SFX.unlock();
        render();
        playSolveFx();
        toast('✅ 조작된 5곳을 모두 찾았다! 다음 단서로 이동합니다.');
      } else {
        SFX.correct();
        toast(`🔎 조작된 곳 발견! ${got} / ${spots.length}`);
      }
      return;
    }
    // 오답: 가벼운 흔들림 + 짧은 잔상 (남발 방지 쿨다운 260ms)
    const now = (window.performance && performance.now) ? performance.now() : Date.now();
    if (now - sdLastMiss < 260) return;
    sdLastMiss = now;
    SFX.warn();
    frame.classList.remove('sd-shake'); void frame.offsetWidth; frame.classList.add('sd-shake');
    window.setTimeout(() => { frame.classList.remove('sd-shake'); }, 380);
    const rp = document.createElement('span');
    rp.className = 'sd-ripple';
    rp.style.left = (nx * 100).toFixed(2) + '%';
    rp.style.top = (ny * 100).toFixed(2) + '%';
    frame.appendChild(rp);
    window.setTimeout(() => { if (rp.parentNode) rp.parentNode.removeChild(rp); }, 620);
  }
  function spotTeacherCheck(q, act) {
    const inp = $('#sdTeacherInput'); const v = inp ? inp.value.trim() : '';
    if (!v) return;
    if (SHA256(v) === DATA.teacher.hash) {
      sessionTeacherPass = v; unlockTeacher(v);
      state.solvedAt[q.id] = Date.now();
      state.cleared[state.act] = Math.max(state.cleared[state.act] || 0, state.q + 1);
      SFX.unlock();
      if (state.q + 1 < act.questions.length) {
        state.q += 1; ui.currentQid = null; ui.solved = false; ui.lastFeedback = null;
        save(); toast('🛠 교사 코드 확인 — 다음 문제로 이동!'); go('question');
      } else {
        if (state.act === DATA.acts.length - 1) state.endedAt = Date.now();
        save(); toast('🛠 교사 코드 확인 — 다음 단계로 이동!'); go(state.act <= 1 ? 'sealBreak' : 'actClear');
      }
    } else { toast('교사 확인용 코드가 맞지 않다.'); if (inp) { inp.value = ''; inp.focus(); } }
  }

  /* ----- 미술관 미로 게임 (a1q9) — 15×15 · 손전등 시야 제한(반경 1, 주변 3×3) + 봉인 열쇠 5개 ----- */
  const MAZE_DIRS = { up: [-1, 0], down: [1, 0], left: [0, -1], right: [0, 1] };
  function mazeKeyTotal(q) { return q.maze.rows.join('').split('K').length - 1; }
  function mazeFresh(q) {
    const rows = q.maze.rows;
    for (let r = 0; r < rows.length; r++) for (let c = 0; c < rows[r].length; c++) if (rows[r][c] === 'S') return { r, c, steps: 0, trail: [r + ',' + c], keys: [] };
    return { r: 1, c: 1, steps: 0, trail: [], keys: [] };
  }
  function mazeLoad(q) {
    const fresh = mazeFresh(q);
    if (!state.maze || typeof state.maze !== 'object') state.maze = {};
    const s = state.maze[q.id];
    if (!s || typeof s.r !== 'number' || !Array.isArray(s.trail) || !Array.isArray(s.keys)) return fresh;
    const rows = q.maze.rows;
    if (!rows[s.r] || rows[s.r][s.c] == null || rows[s.r][s.c] === '#') return fresh;
    return { r: s.r, c: s.c, steps: s.steps || 0, trail: s.trail.slice(), keys: s.keys.slice() };
  }
  function mazeSave(q) {
    if (!state.maze || typeof state.maze !== 'object') state.maze = {};
    const m = ui.maze; if (!m) return;
    state.maze[q.id] = { r: m.r, c: m.c, steps: m.steps, trail: m.trail.slice(), keys: m.keys.slice() };
    save();
  }
  // 손전등(Fog of War): 현재 위치에서 체비셰프 반경 fog칸만 밝게, 지나간 칸은 어렴풋이(탐험 기억)
  function mazeFogRadius(q) { return q.maze.fog == null ? 2 : q.maze.fog; }
  function mazeLit(q, m, r, c) { const f = mazeFogRadius(q); return Math.max(Math.abs(r - m.r), Math.abs(c - m.c)) <= f; }
  // 막다른 길 판단: 지금 칸에서 되돌아가지 않고 ‘아직 줍지 않은 열쇠’ 또는 ‘(열쇠를 다 모았다면) 출구’에 닿을 수 있는가
  function mazeHasGoalAhead(q, m, r, c, blockR, blockC) {
    const rows = q.maze.rows, R = rows.length, C = rows[0].length, total = mazeKeyTotal(q);
    const seen = new Set([blockR + ',' + blockC]);
    const queue = [[r, c]]; seen.add(r + ',' + c);
    while (queue.length) {
      const [cr, cc] = queue.shift();
      const ch = rows[cr][cc];
      if (ch === 'G' && m.keys.length >= total) return true;
      if (ch === 'K' && !m.keys.includes(cr + ',' + cc)) return true;
      for (const k in MAZE_DIRS) {
        const nr = cr + MAZE_DIRS[k][0], nc = cc + MAZE_DIRS[k][1];
        if (nr < 0 || nr >= R || nc < 0 || nc >= C) continue;
        if (rows[nr][nc] === '#') continue;
        const key = nr + ',' + nc;
        if (seen.has(key)) continue;
        seen.add(key); queue.push([nr, nc]);
      }
    }
    return false;
  }
  function mazeHTML(q) {
    const rows = q.maze.rows, R = rows.length, C = rows[0].length, m = ui.maze || mazeFresh(q);
    const total = mazeKeyTotal(q), got = m.keys.length, open = got >= total;
    let cells = '';
    for (let r = 0; r < R; r++) for (let c = 0; c < C; c++) {
      const ch = rows[r][c];
      const key = r + ',' + c;
      const isPlayer = m.r === r && m.c === c;
      const visited = m.trail.includes(key);
      const lit = mazeLit(q, m, r, c);
      if (!lit && !visited) { cells += `<div class="mz-cell fog" aria-hidden="true"></div>`; continue; }
      const dim = !lit && visited;
      if (ch === '#') { cells += `<div class="mz-cell wall${dim ? ' dim' : ''}" aria-hidden="true"></div>`; continue; }
      const isStart = ch === 'S', isGoal = ch === 'G', isKey = ch === 'K';
      const keyGot = isKey && m.keys.includes(key);
      const cls = 'mz-cell path' + (isStart ? ' start' : '') + (isGoal ? ' goal' + (open ? ' open' : ' locked') : '') + (isKey && !keyGot ? ' key' : '') + (isPlayer ? ' player' : '') + (visited && !isPlayer ? ' visited' : '') + (dim ? ' dim' : '');
      const icon = isPlayer ? '🕵' : (isGoal ? (open ? '🏛' : '🔒') : (isKey && !keyGot ? '🔑' : (isStart ? '🚪' : '')));
      const label = isGoal ? (open ? '도착점 미술관 — 열림' : '도착점 미술관 — 잠김(봉인 열쇠 필요)') : (isKey && !keyGot ? '봉인 열쇠' : (isStart ? '출발점' : `길 ${r + 1}행 ${c + 1}열`));
      cells += `<button type="button" class="${cls}" data-mcell="${r},${c}" aria-label="${label}${isPlayer ? ' — 현재 위치' : ''}">${icon}</button>`;
    }
    const remain = Math.max(0, total - got);
    const justSpent = (m._lastSpent != null && performance.now() - (m._lastSpentAt || 0) < 1100) ? m._lastSpent : -1;
    let keySlots = '';
    for (let i = 0; i < total; i++) {
      const spent = i >= remain;
      keySlots += `<span class="mkey${spent ? ' spent' : ''}${spent && i === justSpent ? ' just' : ''}" aria-hidden="true">🔑</span>`;
    }
    return `<div class="maze-wrap" id="mazeWrap">
      <div class="maze-hud">
        <span class="muted small">이동 <b style="color:var(--amber)">${m.steps}</b>칸</span>
        <div class="maze-keys${open ? ' open' : ''}" id="mazeKeys" aria-live="polite">
          <span class="maze-keyicons" aria-hidden="true">${keySlots}</span>
          <span class="maze-keycount">남은 열쇠 <b class="maze-x">×${remain}</b></span>
          <span class="maze-keygot">획득 <b>${got}/${total}</b></span>
          ${open ? `<span class="maze-open-badge">🔓 출구가 열렸다! (${got}/${total} 획득)</span>` : ''}
        </div>
        <span class="small maze-rule">손전등 시야 ${mazeFogRadius(q)}칸 · 한 번에 한 칸씩 · 벽 통과 금지</span>
      </div>
      <div class="maze-grid maze-lg${R >= 15 || C >= 15 ? ' maze-xl' : ''}" style="grid-template-columns:repeat(${C}, 1fr)" role="grid" aria-label="미술관 미로 ${R}×${C} — 손전등 시야 제한">${cells}</div>
      <div class="maze-controls">
        <div class="dpad" role="group" aria-label="방향 버튼">
          <button type="button" class="dp up" data-mdir="up" aria-label="위로">▲</button>
          <button type="button" class="dp left" data-mdir="left" aria-label="왼쪽으로">◀</button>
          <button type="button" class="dp down" data-mdir="down" aria-label="아래로">▼</button>
          <button type="button" class="dp right" data-mdir="right" aria-label="오른쪽으로">▶</button>
        </div>
        <div class="maze-side">
          <button type="button" class="btn btn-sm" id="btnMazeReset">처음부터 ↻</button>
          <p class="muted small">방향 버튼 · 키보드 화살표 · 이웃한 칸 탭으로 이동. 손전등이 비추는 주변 ${mazeFogRadius(q)}칸만 보이고, 지나간 길은 어렴풋이 남는다. 봉인 열쇠 ${total}개를 모두 모아야 도착점(미술관 🏛)이 열린다.</p>
        </div>
      </div>
    </div>`;
  }
  function mazeWarn(msg) { SFX.warn(); toast(msg); }
  function mazeMove(q, act, dir) {
    const m = ui.maze; if (!m || ui.solved) return;
    const d = MAZE_DIRS[dir]; if (!d) return;
    const rows = q.maze.rows;
    const nr = m.r + d[0], nc = m.c + d[1];
    if (nr < 0 || nr >= rows.length || nc < 0 || nc >= rows[0].length || rows[nr][nc] === '#') {
      mazeWarn('벽이다! 통과할 수 없다.'); return;
    }
    const prevR = m.r, prevC = m.c;
    m.r = nr; m.c = nc; m.steps += 1;
    const key = nr + ',' + nc;
    if (!m.trail.includes(key)) m.trail.push(key);
    SFX.step();
    const ch = rows[nr][nc];
    const total = mazeKeyTotal(q);
    if (ch === 'K' && !m.keys.includes(key)) {
      m.keys.push(key); mazeSave(q);
      m._lastSpent = total - m.keys.length; m._lastSpentAt = performance.now();
      if (m.keys.length >= total) { SFX.unlock(); toast(`🔓 출구가 열렸다! (${m.keys.length}/${total} 획득)`); }
      else { SFX.hint(); toast(`🔑 봉인 열쇠 ${m.keys.length}/${total} 획득! 남은 열쇠 ×${total - m.keys.length}`); }
      refreshAnswerArea(q); return;
    }
    if (ch === 'G') {
      if (m.keys.length < total) {
        mazeSave(q); refreshAnswerArea(q);
        mazeWarn(`봉인 열쇠가 더 필요하다 (${m.keys.length}/${total})`);
        return;
      }
      mazeSave(q); refreshAnswerArea(q); submitAnswer(q, act); return;
    }
    mazeSave(q);
    refreshAnswerArea(q);
    if (!mazeHasGoalAhead(q, m, nr, nc, prevR, prevC)) {
      toast('막다른 길이다! 되돌아가라.');
      SFX.warn();
    }
  }
  function mazeTapCell(q, act, r, c) {
    const m = ui.maze; if (!m || ui.solved) return;
    if (m.r === r && m.c === c) return;
    const dr = r - m.r, dc = c - m.c;
    if (Math.abs(dr) + Math.abs(dc) === 1) {
      mazeMove(q, act, dr === -1 ? 'up' : dr === 1 ? 'down' : dc === -1 ? 'left' : 'right');
      return;
    }
    if (dr === 0 || dc === 0) { mazeWarn('한 번에 한 칸씩만! 2칸 이상 이동할 수 없다.'); return; }
    mazeWarn('상하좌우로 한 칸씩만 이동할 수 있다.');
  }

  function widgetValue(q) {
    if (q.inputType === 'tile') {
      const t = ui.tile;
      if (!t || t.slots.some((v) => v == null)) return { error: '여섯 칸을 모두 채워 주세요.' };
      const chars = [];
      for (let g = 0; g < q.groups.length; g++) {
        const ch = hangulSyllable(q.tiles[t.slots[g * 3]], q.tiles[t.slots[g * 3 + 1]], q.tiles[t.slots[g * 3 + 2]]);
        if (!ch) return { error: '초성·중성·종성이 올바르게 조합되지 않았다. 칸의 역할을 확인해라.' };
        chars.push(ch);
      }
      return { value: chars.join('') };
    }
    if (q.inputType === 'keypad') {
      if (!ui.pad) return { error: '전화번호를 눌러 주세요.' };
      return { value: ui.pad };
    }
    if (q.inputType === 'lunch') return { value: ui.lunch.digits.join('') };
    if (q.inputType === 'wordcards') {
      const w = ui.words;
      if (w.placed.some((row) => row.some((v) => v == null))) return { error: '세 낱말의 빈칸을 모두 채워 주세요.' };
      if (w.code.some((v) => v == null)) return { error: '남은 카드로 암호 세 칸을 채워 주세요.' };
      return { value: w.code.map((i) => q.cards[i]).join('') };
    }
    if (q.inputType === 'maze') {
      const m = ui.maze;
      if (!m || q.maze.rows[m.r][m.c] !== 'G') return { error: '아직 도착점에 닿지 않았다.' };
      if (m.keys.length < mazeKeyTotal(q)) return { error: `봉인 열쇠가 더 필요하다 (${m.keys.length}/${mazeKeyTotal(q)})` };
      return { value: '탈출' };
    }
    if (q.inputType === 'colorGrid') {
      const inp = $('#ansInput'); const v = inp ? inp.value.trim() : '';
      if (!v) { if (inp) inp.focus(); return { error: '드러난 한자가 들어간 나라 이름을 입력해 주세요.' }; }
      return { value: v };
    }
    if (q.inputType === 'crossGrid') {
      const inp = $('#ansInput'); const v = inp ? inp.value.trim() : '';
      if (!v) { if (inp) inp.focus(); return { error: '질문에 답하는 나라 이름을 입력해 주세요.' }; }
      return { value: v };
    }
    if (q.inputType === 'stopwatch') return { value: '' };
    if (q.inputType === 'spotDiff') return { value: '' };
    return { value: '' };
  }

  function bindWidgetEvents(q, act) {
    const area = $('#answerArea');
    if (!area) return;
    area.addEventListener('click', (e) => {
      if (ui.solved) return;
      if (e.target.closest('#btnSubmit')) { submitAnswer(q, act); return; }
      if (q.inputType === 'spotDiff') {
        if (e.target.closest('#btnSdZoom')) { ui.sdZoom = !ui.sdZoom; SFX.click(); refreshAnswerArea(q); return; }
        const big = e.target.closest('[data-sd-big]');
        if (big) {
          const sd = q.spotDiff, isO = big.dataset.sdBig === 'orig';
          SFX.click();
          openLightbox(isO ? sd.orig : sd.fake, sd.alt || '', (isO ? '원본 엽서' : '조작된 엽서') + ' — 두 장을 오가며 비교해 보세요');
          return;
        }
        if (e.target.closest('#btnSpotTeacher')) { spotTeacherCheck(q, act); return; }
        const fr = e.target.closest('[data-sd-side]');
        if (fr) { onSpotTap(q, act, fr, e); return; }
        return;
      }
      if (q.inputType === 'tile') {
        const tt = e.target.closest('[data-ttile]');
        if (tt) { onTileTray(q, Number(tt.dataset.ttile)); return; }
        const ts = e.target.closest('[data-tslot]');
        if (ts) { onTileSlot(q, Number(ts.dataset.tslot)); return; }
        if (e.target.closest('#btnTileReset')) { ui.tile = tileFresh(q); SFX.click(); refreshAnswerArea(q); }
        return;
      }
      if (q.inputType === 'keypad') {
        const k = e.target.closest('[data-key]');
        if (!k) return;
        const key = k.dataset.key;
        if (key === 'del') { ui.pad = ui.pad.slice(0, -1); SFX.click(); updatePadDisplay(); return; }
        if (key === 'clear') { ui.pad = ''; SFX.click(); updatePadDisplay(); return; }
        if (ui.pad.length >= 12) { toast('번호가 너무 길다. 지우기로 고쳐라.'); return; }
        ui.pad += key; SFX.dtmf(key); updatePadDisplay();
        k.classList.add('pressed'); setTimeout(() => k.classList.remove('pressed'), 120);
        return;
      }
      if (q.inputType === 'lunch') {
        const lc = e.target.closest('[data-lunch]');
        if (lc) {
          const id = lc.dataset.lunch;
          const [di, ii] = id.split('-').map(Number);
          const cell = q.lunch.menu[di][ii];
          if (cell.color === 'yellow' || cell.color === 'green') {
            const idx = ui.lunch.picked.indexOf(id);
            if (idx >= 0) ui.lunch.picked.splice(idx, 1);
            else if (ui.lunch.picked.length >= 4) { toast('네 글자만 고를 수 있다. 하나를 다시 눌러 빼라.'); return; }
            else ui.lunch.picked.push(id);
            SFX.click(); refreshAnswerArea(q);
          } else {
            if (!ui.lunch.decoy.includes(id)) ui.lunch.decoy.push(id);
            toast((cell.color === 'pink' ? '분홍 ×' : '파랑 ×') + ' 표시 글자는 덫이다. 읽지 마라.');
            SFX.warn(); refreshAnswerArea(q);
          }
          return;
        }
        const li = e.target.closest('[data-linc]');
        if (li) {
          const k = Number(li.dataset.linc), d = Number(li.dataset.d);
          ui.lunch.digits[k] = (ui.lunch.digits[k] + d + 10) % 10;
          const w = li.closest('.wheel'); if (w) $('.digit', w).textContent = String(ui.lunch.digits[k]);
          SFX.dialTick(); return;
        }
        const ld = e.target.closest('[data-ldigit]');
        if (ld) {
          const k = Number(ld.dataset.ldigit);
          ui.lunch.digits[k] = (ui.lunch.digits[k] + 1) % 10;
          ld.textContent = String(ui.lunch.digits[k]); SFX.dialTick(); return;
        }
        if (e.target.closest('#btnLunchReset')) { ui.lunch.picked = []; ui.lunch.decoy = []; SFX.click(); refreshAnswerArea(q); return; }
        return;
      }
      if (q.inputType === 'wordcards') {
        const jt = e.target.closest('[data-jpos]');
        if (jt) { onJigsawTile(q, Number(jt.dataset.jpos)); return; }
        if (e.target.closest('#btnJigsawShuffle')) { resetJigsaw(q); return; }
        const wc = e.target.closest('[data-wcard]');
        if (wc) { onWordCard(q, Number(wc.dataset.wcard)); return; }
        const ws = e.target.closest('[data-wslot]');
        if (ws) { onWordSlot(q, ws.dataset.wslot); return; }
        if (e.target.closest('#btnWordUndo')) { wordUndo(q); return; }
        if (e.target.closest('#btnWordReset')) { ui.words = wordcardsFresh(q); SFX.click(); refreshAnswerArea(q); return; }
        return;
      }
      if (q.inputType === 'maze') {
        const mc = e.target.closest('[data-mcell]');
        if (mc) { const [r, c] = mc.dataset.mcell.split(',').map(Number); mazeTapCell(q, act, r, c); return; }
        const md = e.target.closest('[data-mdir]');
        if (md) { mazeMove(q, act, md.dataset.mdir); return; }
        if (e.target.closest('#btnMazeReset')) { ui.maze = mazeFresh(q); mazeSave(q); SFX.click(); refreshAnswerArea(q); toast('출발점으로 돌아왔다.'); return; }
        return;
      }
      if (q.inputType === 'colorGrid') {
        const cg = e.target.closest('[data-cg]');
        if (cg) {
          const i = Number(cg.dataset.cg);
          if (!ui.colorGrid) ui.colorGrid = q.colorGrid.cells.map(() => false);
          ui.colorGrid[i] = !ui.colorGrid[i]; SFX.click(); updateCgDom(q); return;
        }
        if (e.target.closest('#btnCgReset')) { ui.colorGrid = q.colorGrid.cells.map(() => false); SFX.click(); updateCgDom(q); return; }
        return;
      }
      if (q.inputType === 'crossGrid') {
        const xg = e.target.closest('[data-xg]');
        if (xg) {
          const i = Number(xg.dataset.xg);
          if (!ui.crossGrid) ui.crossGrid = Array.from(q.crossGrid.letters).map(() => false);
          ui.crossGrid[i] = !ui.crossGrid[i]; SFX.click(); updateXgDom(q); return;
        }
        if (e.target.closest('#btnXgReset')) { ui.crossGrid = Array.from(q.crossGrid.letters).map(() => false); SFX.click(); updateXgDom(q); return; }
        return;
      }
      if (q.inputType === 'stopwatch') {
        if (e.target.closest('#btnSw')) { swToggle(q, act); return; }
        if (e.target.closest('#btnSwTeacher')) { swTeacherCheck(q, act); return; }
        return;
      }
    });
    area.addEventListener('keydown', (e) => {
      if (e.target && e.target.id === 'swTeacherInput' && e.key === 'Enter') { e.preventDefault(); swTeacherCheck(q, act); }
      if (e.target && e.target.id === 'sdTeacherInput' && e.key === 'Enter') { e.preventDefault(); spotTeacherCheck(q, act); }
    });
  }

  /* ---------- Act clear ---------- */
  function renderActClear() {
    const ai = state.act, act = DATA.acts[ai];
    const n = act.questions.length;
    const isLast = ai === DATA.acts.length - 1;
    setScreen(`
      <div class="wipe-layer" aria-hidden="true"><i></i><i></i></div>
      <div class="stack">
        <div class="clear-hero">
          <div class="kicker">${esc(act.kicker)} · CLEARED</div>
          <div class="seal-big">봉인 ${ai + 1} 해제</div>
          <h2 style="margin-top:8px">${esc(act.title)} — ${n}개의 단서를 모두 풀었다</h2>
          <p class="muted" style="margin-top:8px">${isLast ? '세 번째 봉인이 열렸다. 새벽빛 속에서 마지막 문이 열린다.' : (ai === 0 ? '첫 번째 봉인이 열렸다. 두 번째 봉인 영상으로 다음 무대를 확인하라.' : '두 번째 봉인이 열렸다. 마지막 봉인 영상으로 진짜 거점을 확인하라.')}</p>
          <div class="row" style="justify-content:center; margin-top:20px">
            <button class="btn btn-primary" id="btnUnlock" type="button">${isLast ? '엔딩 영상 보기 ▶' : (ai === 0 ? '봉인 1 파열 영상 보기 ▶' : (ai === 1 ? '봉인 2 해제 영상 보기 ▶' : '봉인 해제 영상 보기 ▶'))}</button>
          </div>
        </div>
        ${stillCard(act.clearStill, act.clearAlt, act.clearCaption, 'still-clear')}
        <div class="card tight">
          <div class="row" style="justify-content:space-between">
            <span class="muted small">현재까지 진행</span>
            <span class="small"><b style="color:var(--amber)">${solvedCount()} / ${totalQuestions()}</b> 문제 · 사용 힌트 <b style="color:var(--amber)">${state.hintsUsed}</b>개 · 남은 시간 <b style="color:var(--amber)">${fmtClock(timerRemainMs())}</b></span>
          </div>
        </div>
      </div>`, true);
    screen.classList.add('unlock-wipe');
    $('#btnUnlock').addEventListener('click', () => { SFX.click(); go(state.act <= 1 ? 'sealBreak' : 'unlockVideo'); });
  }

  /* ---------- Unlock / ending video ---------- */
  function renderUnlockVideo() {
    const ai = state.act, act = DATA.acts[ai];
    const u = act.unlock;
    state.unlockSeen[ai] = true;
    const nextAct = state.act < DATA.acts.length - 1 ? DATA.acts[state.act + 1] : null;
    const goLabel = nextAct ? '📂 ACT ' + (state.act + 2) + ' 열기 →' : '📂 FINALE 열기 →';
    setScreen(`
      <div class="wipe-layer" aria-hidden="true"><i></i><i></i></div>
      <div class="stack">
        <div class="kicker">${esc(u.kicker)}</div>
        <div class="video-stage vstage" id="unlockStage">
          <video id="unlockVideo" src="${u.video}" poster="${u.poster}" playsinline preload="auto"></video>
          <div class="vid-curtain" aria-hidden="true"></div>
          <div class="video-sub"><span id="unlockSub"></span></div>
          <div class="video-top-title">
            <div class="v-kicker">${esc(u.kicker)}</div>
            <div class="v-title">${esc(u.title)}</div>
            <div class="v-text">${esc(u.text)}</div>
          </div>
          <div class="video-end" id="unlockEnd">
            <div class="ve-kicker">${esc(u.kicker)}</div>
            <div class="ve-title">${esc(u.title)}</div>
            <button class="btn btn-primary ve-go" id="btnUnlockNext" type="button">${goLabel}</button>
            <button class="btn btn-sm ve-replay" id="btnUnlockReplay" type="button">↻ 영상 다시 보기</button>
          </div>
        </div>
        <div class="video-actions">
          <span class="muted small">영상은 끝까지 시청합니다. 영상이 끝나면 나타나는 <b>📂 버튼</b>을 눌러 다음 무대로 들어갑니다. 영상이 재생되는 동안에는 90분 타이머가 멈춥니다.</span>
          <div class="row">
            <button class="btn btn-sm" id="unmuteBtn2" type="button" hidden>🔊 소리 켜기</button>
          </div>
        </div>
      </div>`, true);
    screen.classList.add('unlock-wipe');
    const v = $('#unlockVideo');
    const stage = $('#unlockStage');
    const endOv = $('#unlockEnd');
    const um = $('#unmuteBtn2');
    const nextAfterVideo = () => {
      resumeTimerAfterVideo();
      if (state.act < DATA.acts.length - 1) {
        state.act += 1; state.q = state.cleared[state.act]; ui.currentQid = null; ui.solved = false; ui.lastFeedback = null; ui.sort = null;
        go('actIntro');
      } else {
        if (!state.endedAt) state.endedAt = Date.now();
        go('finale');
      }
    };
    // 영상이 끝나도 자동 전환하지 않고 — 종료 버튼(📂)을 직접 눌러 다음 단계로 (별도 스킵 버튼 없음)
    // (자막은 u.lines 와 동기화 · 재생 시작/종료 시 커튼으로 페이드 인/아웃)
    bindVideo(v, u.lines || [], () => { if (endOv) endOv.classList.add('show'); }, stage, $('#unlockSub'), um);
    bindVideoTimer(v);
    if (um) um.addEventListener('click', () => { v.muted = false; um.hidden = true; v.play().catch(() => {}); });
    $('#btnUnlockNext').addEventListener('click', () => { SFX.click(); try { v.pause(); } catch (e) {} nextAfterVideo(); });
    $('#btnUnlockReplay').addEventListener('click', () => {
      SFX.click(); if (endOv) endOv.classList.remove('show');
      if (stage) { stage.classList.remove('ended'); stage.classList.remove('playing'); void stage.offsetWidth; }
      try { v.currentTime = 0; } catch (e) {} v.play().catch(() => {});
    });
  }

  /* ---------- 봉인 파열/해제 영상 + ‘봉인 N 해제’ 확인 창 (ACT 1→2: seal1_break, ACT 2→3: seal2_break) ---------- */
  const SEAL_CFG = [
    {
      n: 1, src: 'assets/video/seal1_break.mp4', poster: 'assets/video/seal1_break_poster.jpg',
      kicker: 'SEAL 01 · 봉인 파열', vKicker: 'SEAL 01 BREAK', vTitle: '붉은 봉인이 갈라진다',
      vText: '첫 번째 봉인에 금이 가고, 단단한 밀랍이 조각조각 부서져 흩어진다.',
      endKicker: 'SEAL 01 BROKEN', endTitle: '봉인이 깨졌다', nextLabel: '봉인 1 해제 확인 →',
      openKicker: 'SEAL 01 · OPEN', modalTitle: '봉인 1 해제',
      modalText: '붉은 봉인이 갈라지고 조각조각 부서져 흩어졌다.<br>ACT 1의 단서 9개를 모두 풀어 첫 번째 봉인이 열렸다.<br>이제 다음 무대로 —',
    },
    {
      n: 2, src: 'assets/video/seal2_break.mp4', poster: 'assets/video/seal2_break_poster.jpg',
      kicker: 'SEAL 02 · 봉인 해제', vKicker: 'SEAL 02 UNLOCK', vTitle: '열쇠가 문을 열고, 봉인이 부서진다',
      vText: '벽에 걸린 낡은 열쇠가 자물쇠를 돌리자 철컥 — 무거운 철문이 열리고, 문 너머 붉은 봉인 2가 균열 끝에 산산조각 난다.',
      endKicker: 'SEAL 02 BROKEN', endTitle: '봉인 2가 부서졌다', nextLabel: '봉인 2 해제 확인 →',
      openKicker: 'SEAL 02 · OPEN', modalTitle: '봉인 2 해제',
      modalText: '열쇠가 자물쇠에 들어가 철컥 돌아가고, 굳게 닫혔던 철문이 열렸다. 문 너머 붉은 봉인 2가 갈라지며 산산조각 났다.<br>ACT 2의 단서 9개를 모두 풀어 두 번째 봉인이 열렸다.<br>이제 다음 무대로 —',
    },
  ];
  function sealCfg(act) { return SEAL_CFG[act === 1 ? 1 : 0]; }
  function showSealModal(act) {
    const C = sealCfg(act);
    const root = openModal(`
      <div class="seal-break" id="sealBreakCard">
        <div class="seal-shards${C.n === 2 ? ' lock' : ''}" aria-hidden="true"><i></i><i></i><i></i><i></i><i></i><i></i><i></i><i></i><i></i></div>
        <div class="sb-kicker">${C.openKicker}</div>
        <h3 class="sb-title">${C.modalTitle}</h3>
        <p class="sb-text">${C.modalText}</p>
        <div class="modal-actions">
          <button class="btn btn-primary sb-go" id="btnSealGo" type="button">다음으로 →</button>
        </div>
      </div>`);
    const mdlSeal = root.querySelector('.modal'); if (mdlSeal) mdlSeal.classList.add('seal-modal');
    const go2 = root.querySelector('#btnSealGo');
    if (go2) go2.addEventListener('click', () => { SFX.click(); closeModal(); resumeTimerAfterVideo(); go('unlockVideo'); });
  }
  function renderSealBreak() {
    const C = sealCfg(state.act);
    setScreen(`
      <div class="wipe-layer" aria-hidden="true"><i></i><i></i></div>
      <div class="stack">
        <div class="kicker">${C.kicker}</div>
        <div class="video-stage vstage" id="sealStage">
          <video id="sealVideo" src="${C.src}" poster="${C.poster}" playsinline preload="auto"></video>
          <div class="vid-curtain" aria-hidden="true"></div>
          <div class="video-sub"><span id="sealSub"></span></div>
          <div class="video-top-title">
            <div class="v-kicker">${C.vKicker}</div>
            <div class="v-title">${C.vTitle}</div>
            <div class="v-text">${C.vText}</div>
          </div>
          <div class="video-end" id="sealEnd">
            <div class="ve-kicker">${C.endKicker}</div>
            <div class="ve-title">${C.endTitle}</div>
            <button class="btn btn-primary ve-go" id="btnSealNext" type="button">${C.nextLabel}</button>
            <button class="btn btn-sm ve-replay" id="btnSealReplay" type="button">↻ 영상 다시 보기</button>
          </div>
        </div>
        <div class="video-actions">
          <span class="muted small">영상이 끝나면 <b>${C.modalTitle}</b> 확인 창이 나타납니다. 영상이 재생되는 동안에는 90분 타이머가 멈춥니다.</span>
          <div class="row"><button class="btn btn-sm" id="unmuteBtn3" type="button" hidden>🔊 소리 켜기</button></div>
        </div>
      </div>`, true);
    screen.classList.add('unlock-wipe');
    const v = $('#sealVideo');
    const stage = $('#sealStage');
    const endOv = $('#sealEnd');
    const um = $('#unmuteBtn3');
    if (um) um.addEventListener('click', () => { v.muted = false; um.hidden = true; v.play().catch(() => {}); });
    bindVideo(v, [], () => { if (endOv) endOv.classList.add('show'); showSealModal(state.act); }, stage, $('#sealSub'), um);
    bindVideoTimer(v);
    $('#btnSealNext').addEventListener('click', () => { SFX.click(); showSealModal(state.act); });
    $('#btnSealReplay').addEventListener('click', () => {
      SFX.click(); closeModal(); if (endOv) endOv.classList.remove('show');
      if (stage) { stage.classList.remove('ended'); stage.classList.remove('playing'); void stage.offsetWidth; }
      try { v.currentTime = 0; } catch (e) {} v.play().catch(() => {});
    });
  }

  /* ---------- Finale / certificate ---------- */
  // 시간 계산을 한 곳으로 모은다 — 세 숫자가 서로 맞도록:
  //   총 클리어 시간(타이머 기준, usedMs) = 90:00 − 남은 시간(remainMs)
  //   실제 경과(wallMs) = 시작 ~ 종료(영상 시청으로 타이머가 멈춘 시간 extraMs 포함)
  function computeResult() {
    const ended = state.endedAt || Date.now();
    const wallMs = Math.max(0, ended - (state.startAt || ended));
    const totalSec = META.durationMin * 60;
    const timerOn = !!(state.started && state.timerEnd != null);
    // 초 단위로 먼저 맞춘 뒤 표시한다 — 초 단위 버림 때문에 ‘총 클리어 + 남은 시간 = 90:00’이 1초 어긋나지 않게
    const remainSec = Math.max(0, Math.min(totalSec, Math.floor(timerRemainMs(ended) / 1000)));
    const usedSec = timerOn ? totalSec - remainSec : Math.min(totalSec, Math.floor(wallMs / 1000));
    const remainMs = timerOn ? remainSec * 1000 : Math.max(0, totalSec - usedSec) * 1000;
    const usedMs = usedSec * 1000;
    const extraMs = Math.max(0, wallMs - usedMs);
    const mins = usedMs / 60000;
    const hints = state.hintsUsed;
    let grade = DATA.grades[DATA.grades.length - 1];
    if (hints <= 3 && mins <= 65) grade = DATA.grades[0];
    else if (hints <= 6 && mins <= 80) grade = DATA.grades[1];
    else if (hints <= 10) grade = DATA.grades[2];
    return { elapsedMs: usedMs, usedMs, wallMs, remainMs, extraMs, hints, grade, ended };
  }

  function dateText(ts) {
    const d = new Date(ts);
    return d.getFullYear() + '. ' + String(d.getMonth() + 1).padStart(2, '0') + '. ' + String(d.getDate()).padStart(2, '0') + '.';
  }

  function certHTML() {
    const r = computeResult();
    const st = state.student;
    return `
      <div class="cert" id="certCard">
        <div class="cert-top"><span>◆ CLEAR CERTIFICATE</span><span>${esc(META.school)} · ${esc(META.gradeName)}</span></div>
        <h2>사라진 선생님과 세 개의 봉인<br><span class="muted" style="font-size:.62em; font-weight:600">— 클리어 인증서 —</span></h2>
        <div class="cert-name">${esc(st.name || '수사관')}</div>
        <div class="cert-meta"><span class="cert-no">학번 ${esc(st.no || '—')}</span><span class="cert-meta-sep" aria-hidden="true">|</span><span class="cert-school">${esc(META.school)} ${esc(META.gradeName)}</span></div>
        <div class="cert-grid">
          <div class="cert-cell"><div class="k">총 클리어 시간</div><div class="v">${esc(fmtElapsed(r.usedMs))}</div></div>
          <div class="cert-cell"><div class="k">남은 시간</div><div class="v">${esc(fmtClock(r.remainMs))}</div></div>
          <div class="cert-cell"><div class="k">사용 힌트</div><div class="v">${r.hints}개</div></div>
          <div class="cert-cell"><div class="k">푼 단서</div><div class="v">${solvedCount()} / ${totalQuestions()}</div></div>
          <div class="grade-badge" style="grid-column:span 2">
            <div class="g">${esc(r.grade.code)}</div>
            <div class="gn">${esc(r.grade.name)}</div>
          </div>
        </div>
        <div class="cert-foot">
          <div class="muted small">완료일 ${esc(dateText(r.ended))}<br>세 개의 봉인을 모두 해제하고 선생님을 찾아냈다.<br><span class="cert-elapsed">실제 경과 ${esc(fmtElapsed(r.wallMs))} · 총 클리어 ${esc(fmtElapsed(r.usedMs))} + 남은 시간 ${esc(fmtClock(r.remainMs))} = 90:00${r.extraMs > 30000 ? ' (영상 시청 등으로 타이머가 멈춘 시간 ' + esc(fmtElapsed(r.extraMs)) + ' 별도)' : ''}</span></div>
          <div class="cert-stamp"><b>운양중</b><span>사회과</span><span>인증</span></div>
        </div>
      </div>`;
  }

  function renderFinale() {
    const f = DATA.finale;
    setScreen(`
      <div class="stack">
        <div class="center">
          <div class="kicker">FINALE · 83 ~ 90′</div>
          <h2 style="margin-top:6px">${esc(f.heading)}</h2>
        </div>
        ${stillCard(f.still, f.stillAlt, f.stillCaption, 'still-finale')}
        <div class="card">
          <p class="brief-text dim">${esc(f.text)}</p>
        </div>
        <div class="cert-wrap">${certHTML()}</div>
        <div class="cert-btns">
          <button class="btn btn-primary" id="btnSaveImg" type="button">인증서 이미지로 저장 (PNG)</button>
          <a class="btn" href="${esc(META.feedbackUrl)}" target="_blank" rel="noopener">소감 작성하러 가기 ↗</a>
          <button class="btn btn-ghost" id="btnCertView" type="button">인증서 크게 보기</button>
        </div>
        <p class="muted small center">화면을 캡처하거나 ‘이미지로 저장’을 눌러 인증서를 제출하세요. 활동지의 ‘최종 클리어 스탬프’ 칸에 교사 확인을 받아도 좋다.</p>
      </div>`, true);
    $('#btnSaveImg').addEventListener('click', () => { SFX.click(); saveCertImage(); });
    $('#btnCertView').addEventListener('click', () => { SFX.click(); go('cert'); });
  }

  function renderCert() {
    setScreen(`
      <div class="stack">
        <div class="cert-wrap">${certHTML()}</div>
        <div class="cert-btns">
          <button class="btn btn-primary" id="btnSaveImg" type="button">인증서 이미지로 저장 (PNG)</button>
          <a class="btn" href="${esc(META.feedbackUrl)}" target="_blank" rel="noopener">소감 작성하러 가기 ↗</a>
          <button class="btn btn-ghost" id="btnBackFinale" type="button">← 피날레로</button>
        </div>
      </div>`, true);
    $('#btnSaveImg').addEventListener('click', () => { SFX.click(); saveCertImage(); });
    $('#btnBackFinale').addEventListener('click', () => go('finale'));
  }

  async function saveCertImage() {
    try {
      if (document.fonts && document.fonts.ready) { try { await document.fonts.ready; } catch (e) {} }
      const r = computeResult();
      const W = 1200, H = 1500;
      const c = document.createElement('canvas'); c.width = W; c.height = H;
      const x = c.getContext('2d');
      const g = x.createLinearGradient(0, 0, W, H);
      g.addColorStop(0, '#171e2d'); g.addColorStop(.55, '#0b0f18'); g.addColorStop(1, '#1d1710');
      x.fillStyle = g; x.fillRect(0, 0, W, H);
      // 장식
      x.strokeStyle = '#b8893a'; x.lineWidth = 6; x.strokeRect(34, 34, W - 68, H - 68);
      x.strokeStyle = 'rgba(232,180,85,.42)'; x.lineWidth = 2; x.strokeRect(54, 54, W - 108, H - 108);
      x.textAlign = 'center'; x.fillStyle = '#e8b455';
      x.font = '700 24px Pretendard, sans-serif';
      x.fillText('◆  CLEAR CERTIFICATE  ◆', W / 2, 130);
      x.fillStyle = '#9aa6bc'; x.font = '600 24px Pretendard, sans-serif';
      x.fillText(META.school + ' · ' + META.gradeName + ' · 2026학년도 학년말', W / 2, 175);
      x.fillStyle = '#f1f4fa'; x.font = '900 68px Pretendard, sans-serif';
      x.fillText('사라진 선생님과 세 개의 봉인', W / 2, 280);
      x.fillStyle = '#c3cad9'; x.font = '600 30px Pretendard, sans-serif';
      x.fillText('— 클리어 인증서 —', W / 2, 335);

      // 이름 · 학번 (이름과 학번이 붙어 보이지 않게 줄을 나눈다)
      x.fillStyle = '#e8b455'; x.font = '900 104px Pretendard, sans-serif';
      x.fillText(state.student.name || '수사관', W / 2, 500);
      x.fillStyle = '#9aa6bc'; x.font = '600 32px Pretendard, sans-serif';
      x.fillText('학번 ' + (state.student.no || '—') + '  |  ' + META.school + ' ' + META.gradeName, W / 2, 560);
      x.strokeStyle = 'rgba(232,180,85,.35)'; x.lineWidth = 2;
      x.beginPath(); x.moveTo(W / 2 - 300, 590); x.lineTo(W / 2 + 300, 590); x.stroke();

      // 4칸 (총 클리어 시간 + 남은 시간 = 90:00)
      const cells = [
        ['총 클리어 시간', fmtElapsed(r.usedMs)],
        ['남은 시간', fmtClock(r.remainMs)],
        ['사용 힌트', r.hints + '개'],
        ['푼 단서', solvedCount() + ' / ' + totalQuestions()]
      ];
      const cw = 252, gap = 18, x0 = (W - (cw * 4 + gap * 3)) / 2;
      cells.forEach((cell, i) => {
        const cx = x0 + i * (cw + gap);
        x.fillStyle = 'rgba(0,0,0,.28)'; x.fillRect(cx, 640, cw, 150);
        x.strokeStyle = 'rgba(232,180,85,.35)'; x.lineWidth = 2; x.strokeRect(cx, 640, cw, 150);
        x.fillStyle = '#9aa6bc'; x.font = '700 22px Pretendard, sans-serif';
        x.fillText(cell[0], cx + cw / 2, 690);
        x.fillStyle = '#f1f4fa'; x.font = '800 32px Pretendard, sans-serif';
        x.fillText(cell[1], cx + cw / 2, 752);
      });
      // 등급
      x.fillStyle = 'rgba(232,180,85,.14)';
      x.fillRect(x0, 830, W - x0 * 2, 300);
      x.strokeStyle = '#e8b455'; x.lineWidth = 3; x.strokeRect(x0, 830, W - x0 * 2, 300);
      x.fillStyle = '#e8b455'; x.font = '900 190px Pretendard, sans-serif';
      x.fillText(r.grade.code, W / 2, 1022);
      x.fillStyle = '#f5cf86'; x.font = '800 44px Pretendard, sans-serif';
      x.fillText(r.grade.name, W / 2, 1090);

      // 날짜 · 문구
      x.fillStyle = '#c3cad9'; x.font = '600 28px Pretendard, sans-serif';
      x.fillText('세 개의 봉인을 모두 해제하고 선생님을 찾아냈다.', W / 2, 1206);
      x.fillStyle = '#9aa6bc'; x.font = '600 26px Pretendard, sans-serif';
      x.fillText('완료일 ' + dateText(r.ended), W / 2, 1252);

      // 도장
      x.save(); x.translate(955, 1330); x.rotate(-0.14);
      x.strokeStyle = 'rgba(224,82,82,.85)'; x.lineWidth = 7;
      x.beginPath(); x.arc(0, 0, 86, 0, Math.PI * 2); x.stroke();
      x.fillStyle = 'rgba(255,150,150,.95)'; x.textAlign = 'center';
      x.font = '900 34px Pretendard, sans-serif'; x.fillText('운양중', 0, -14);
      x.font = '800 26px Pretendard, sans-serif'; x.fillText('사회과', 0, 22); x.fillText('인증', 0, 54);
      x.restore();
      x.fillStyle = '#6f7b92'; x.font = '600 22px Pretendard, sans-serif'; x.textAlign = 'left';
      x.fillText('CASE FILE 2026-12-24 · ' + totalQuestions() + ' CLUES · 3 SEALS', 80, H - 80);

      const a = document.createElement('a');
      a.download = '방탈출_클리어인증서_' + (state.student.name || '수사관') + '.png';
      a.href = c.toDataURL('image/png');
      document.body.appendChild(a); a.click(); a.remove();
      toast('인증서 이미지를 저장했습니다.');
    } catch (e) { toast('이미지 저장에 실패했습니다. 화면 캡처를 이용해 주세요.'); }
  }

  /* ============================================================
     Lightbox
     ============================================================ */
  // 라이트박스: 화면 안에 이미지 전체가 한눈에 들어오게 맞추고(최대 92vw × 78dvh),
  // ＋/－ 버튼은 1.0 → 1.4 → 1.8 배율로 단계 조절. 이미지/배경 재클릭 시 즉시 닫기 유지.
  const LB_ZOOMS = [1, 1.4, 1.8];
  let lb = { zoom: 1, baseW: 0, baseH: 0 };
  function applyLightboxZoom(z) {
    const img = $('#lbImg'), sc = $('#lbScroll');
    let best = 1e9, idx = 0;
    LB_ZOOMS.forEach((v, k) => { const d = Math.abs(v - z); if (d < best) { best = d; idx = k; } });
    lb.zoom = LB_ZOOMS[idx];
    if (lb.zoom <= 1.001) {
      img.style.width = ''; img.style.height = ''; img.classList.remove('zoomed');
    } else {
      img.classList.add('zoomed');
      img.style.width = Math.round(lb.baseW * lb.zoom) + 'px';
      img.style.height = Math.round(lb.baseH * lb.zoom) + 'px';
    }
    const zl = $('#lbZoom'); if (zl) zl.textContent = Math.round(lb.zoom * 100) + '%';
    if (!sc) return;
    if (lb.zoom > 1.001) {
      window.requestAnimationFrame(() => {
        sc.scrollLeft = Math.max(0, (sc.scrollWidth - sc.clientWidth) / 2);
        sc.scrollTop = Math.max(0, (sc.scrollHeight - sc.clientHeight) / 2);
      });
    } else { sc.scrollLeft = 0; sc.scrollTop = 0; }
  }
  function fitLightbox() {
    const img = $('#lbImg'), sc = $('#lbScroll');
    if (!img.naturalWidth) return;
    const maxW = Math.min(window.innerWidth * 0.92, (sc.clientWidth || window.innerWidth) - 16);
    const maxH = window.innerHeight * 0.78;
    const s = Math.min(maxW / img.naturalWidth, maxH / img.naturalHeight);
    lb.baseW = Math.max(1, Math.round(img.naturalWidth * s));
    lb.baseH = Math.max(1, Math.round(img.naturalHeight * s));
    applyLightboxZoom(1);
  }
  function openLightbox(src, alt, cap) {
    const box = $('#lightbox'), img = $('#lbImg'), sc = $('#lbScroll');
    img.src = src; img.alt = alt || ''; $('#lbCap').textContent = cap || '';
    img.style.width = ''; img.style.height = ''; img.classList.remove('zoomed');
    lb = { zoom: 1, baseW: 0, baseH: 0 };
    const zl = $('#lbZoom'); if (zl) zl.textContent = '100%';
    box.hidden = false; document.body.style.overflow = 'hidden';
    if (sc) { sc.scrollLeft = 0; sc.scrollTop = 0; }
    if (img.complete && img.naturalWidth) fitLightbox(); else img.addEventListener('load', fitLightbox, { once: true });
  }
  function closeLightbox() { $('#lightbox').hidden = true; document.body.style.overflow = ''; }
  function zoomLightbox(dir) {
    if (!lb.baseW) fitLightbox();
    let idx = 0, best = 1e9;
    LB_ZOOMS.forEach((v, k) => { const d = Math.abs(v - lb.zoom); if (d < best) { best = d; idx = k; } });
    idx = Math.max(0, Math.min(LB_ZOOMS.length - 1, idx + dir));
    applyLightboxZoom(LB_ZOOMS[idx]);
  }
  $('#lbClose').addEventListener('click', closeLightbox);
  $('#lbIn').addEventListener('click', () => zoomLightbox(1));
  $('#lbOut').addEventListener('click', () => zoomLightbox(-1));
  window.addEventListener('resize', () => { if (!$('#lightbox').hidden) fitLightbox(); });
  // 확대 이미지 자체(또는 배경)를 다시 클릭하면 바로 닫힌다. ＋/－/× 버튼과 ESC는 그대로 동작.
  $('#lightbox').addEventListener('click', (e) => {
    if (e.target === $('#lightbox') || e.target === $('#lbScroll') || e.target === $('#lbImg') || e.target === $('#lbCap')) closeLightbox();
  });

  /* ============================================================
     Modal helpers
     ============================================================ */
  function openModal(html, wide) {
    const root = $('#modalRoot');
    root.innerHTML = `<div class="modal-back" id="modalBack"><div class="modal${wide ? ' wide' : ''}" role="dialog" aria-modal="true">${html}</div></div>`;
    document.body.style.overflow = 'hidden';
    $('#modalBack').addEventListener('click', (e) => { if (e.target.id === 'modalBack') closeModal(); });
    return root;
  }
  function closeModal() { $('#modalRoot').innerHTML = ''; document.body.style.overflow = ''; }

  function showTimeUpModal() {
    SFX.wrong();
    const teacherBtn = (TEACHER_QUERY || teacherUnlocked) ? '<button class="btn" id="tuTeacher" type="button">교사 메뉴 (시간 연장)</button>' : '';
    const root = openModal(`
      <div class="modal-head"><h3>⏱ 90분 종료</h3></div>
      <p class="dim">수사 시간 90분이 모두 지났다. 선생님이 기다리고 있다. 지금까지의 기록은 그대로 남아 있다.</p>
      <div class="modal-actions">
        <button class="btn btn-primary" id="tuContinue" type="button">계속 진행하기</button>
        ${teacherBtn}
      </div>`);
    $('#tuContinue').addEventListener('click', closeModal);
    const tt = $('#tuTeacher'); if (tt) tt.addEventListener('click', () => { closeModal(); requestTeacherPanel(); });
  }

  /* ============================================================
     Teacher mode
     ============================================================ */
  let logoClicks = [];
  let recClicks = [];
  const REC_CLICKS_NEEDED = 5;                // REC 5연속 탭 → 교사 모드 비밀번호 창
  const REC_CLICK_WINDOW_MS = 2500;           // 2.5초 안에 5회(카운트 초과·시간 경과 시 리셋)
  let sessionTeacherPass = '';
  const TEACHER_KEY = 'escape2026_teacher_v1';   // 교사 모드 영구 플래그(학생 모드에서는 절대 생성되지 않음)
  let teacherUnlocked = false;                   // 한 번 코드(3026) 인증 → 새로고침·화면 이동 뒤에도 유지(?reset=1만 해제)
  let teacherNotesCache = null;                  // 교사 인증 시 복호화한 정답·해설 캐시(비밀번호는 저장하지 않음)
  function tryTeacherPassword(pass) {
    if (SHA256(pass) === DATA.teacher.hash) { sessionTeacherPass = pass; return true; }
    return false;
  }
  function loadTeacherFlag() {
    try {
      const raw = localStorage.getItem(TEACHER_KEY);
      if (!raw) return false;
      const o = JSON.parse(raw);
      if (o && o.unlocked === true) {
        teacherUnlocked = true;
        teacherNotesCache = Array.isArray(o.notes) ? o.notes : null;
        return true;
      }
    } catch (e) { /* 저장소 접근 불가 시 학생 모드로 동작 */ }
    return false;
  }
  function saveTeacherFlag() {
    try { localStorage.setItem(TEACHER_KEY, JSON.stringify({ unlocked: true, notes: teacherNotesCache || [] })); } catch (e) {}
  }
  function clearTeacherFlag() {
    teacherUnlocked = false; teacherNotesCache = null;
    try { localStorage.removeItem(TEACHER_KEY); } catch (e) {}
    const bar = $('#teacherBar'); if (bar) bar.remove();
  }
  // 비밀번호 확인 직후: 정답·해설 복호화 → localStorage 플래그 저장 → 플로팅 교사 툴바 표시
  function unlockTeacher(pass) {
    teacherUnlocked = true;
    try {
      const obj = JSON.parse(decryptText(pass, DATA.teacher.blob));
      teacherNotesCache = obj.notes || [];
    } catch (e) { teacherNotesCache = null; }
    saveTeacherFlag();
    renderTeacherBar();
  }
  // 교사 메뉴 호출: 이미 인증된 기기에서는 비밀번호를 다시 묻지 않고 바로 패널을 연다
  function requestTeacherPanel() {
    if (teacherUnlocked) openTeacherPanel();
    else openTeacherLogin();
  }

  /* ---------- 플로팅 교사 툴바(교사 모드 ON일 때만 표시) + 한 번의 탭으로 이전/다음 단계 이동 ---------- */
  function teacherSteps() {
    const steps = [{ phase: 'landing' }, { phase: 'opening' }, { phase: 'brief' }];
    DATA.acts.forEach((act, ai) => {
      steps.push({ phase: 'actIntro', act: ai });
      act.questions.forEach((q, qi) => steps.push({ phase: 'question', act: ai, q: qi }));
      if (ai === DATA.acts.length - 1) steps.push({ phase: 'actClear', act: ai });
      if (ai === 0 || ai === 1) steps.push({ phase: 'sealBreak', act: ai });
      steps.push({ phase: 'unlockVideo', act: ai });
    });
    steps.push({ phase: 'finale' });
    steps.push({ phase: 'cert' });
    return steps;
  }
  function teacherStepIndex() {
    const steps = teacherSteps(), ph = state.phase;
    if (ph === 'question') return steps.findIndex((s) => s.phase === 'question' && s.act === state.act && s.q === state.q);
    if (ph === 'actIntro' || ph === 'actClear' || ph === 'unlockVideo' || ph === 'sealBreak') return steps.findIndex((s) => s.phase === ph && s.act === state.act);
    return steps.findIndex((s) => s.phase === ph);
  }
  function teacherGoStep(idx) {
    const steps = teacherSteps();
    if (idx < 0 || idx >= steps.length) return false;
    const st = steps[idx], ai = st.act;
    document.querySelectorAll('video').forEach((v) => { try { v.pause(); } catch (e) {} });
    if (ai != null) for (let i = 0; i < ai; i++) state.cleared[i] = DATA.acts[i].questions.length;
    if (st.phase === 'actIntro') {
      state.act = ai; state.q = Math.min(state.cleared[ai] || 0, DATA.acts[ai].questions.length - 1);
      ui.currentQid = null; ui.solved = false; ui.lastFeedback = null; ui.sort = null;
      if (ai > 0) state.unlockSeen[ai - 1] = true;
    } else if (st.phase === 'question') {
      state.act = ai; state.q = st.q;
      state.cleared[ai] = Math.max(state.cleared[ai] || 0, st.q);   // 건너뛴 앞 문제는 통과 처리(교사 점프와 동일)
      ui.currentQid = null; ui.solved = false; ui.lastFeedback = null; ui.sort = null;
      if (ai > 0) state.unlockSeen[ai - 1] = true;
    } else if (st.phase === 'actClear' || st.phase === 'unlockVideo' || st.phase === 'sealBreak') {
      state.act = ai; state.q = DATA.acts[ai].questions.length - 1;
      state.cleared[ai] = DATA.acts[ai].questions.length;
      ui.currentQid = null; ui.solved = false; ui.lastFeedback = null; ui.sort = null;
      if (ai > 0) state.unlockSeen[ai - 1] = true;
    } else if (st.phase === 'brief') {
      state.openingSeen = true;
    } else if (st.phase === 'finale' || st.phase === 'cert') {
      if (!state.endedAt) state.endedAt = Date.now();
    }
    if (['actIntro', 'question', 'actClear', 'unlockVideo', 'sealBreak'].indexOf(st.phase) !== -1 && !state.started) {
      state.started = true; state.startAt = Date.now(); state.timerEnd = Date.now() + META.durationMin * 60000;
      state.pausedRemain = null; state.timeUpShown = false;
    }
    save();
    go(st.phase);
    return true;
  }
  function renderTeacherBar() {
    let bar = $('#teacherBar');
    if (!teacherUnlocked) { if (bar) bar.remove(); return; }
    if (!bar) {
      bar = document.createElement('div');
      bar.id = 'teacherBar'; bar.className = 'teacher-bar';
      bar.setAttribute('role', 'region'); bar.setAttribute('aria-label', '교사 모드 도구 막대 (학생에게는 보이지 않음)');
      bar.innerHTML = '<span class="tb-tag">🛠 교사 모드</span>' +
        '<button class="tb-btn" id="tbPrev" type="button">← 이전</button>' +
        '<button class="tb-btn" id="tbNext" type="button">다음 →</button>' +
        '<button class="tb-btn" id="tbPanel" type="button">패널</button>' +
        '<button class="tb-btn tb-off" id="tbOff" type="button">끄기</button>';
      document.body.appendChild(bar);
      bar.querySelector('#tbPrev').addEventListener('click', () => { const i = teacherStepIndex(); if (i > 0) { SFX.click(); teacherGoStep(i - 1); } });
      bar.querySelector('#tbNext').addEventListener('click', () => { const i = teacherStepIndex(), n = teacherSteps().length; if (i >= 0 && i < n - 1) { SFX.click(); teacherGoStep(i + 1); } });
      bar.querySelector('#tbPanel').addEventListener('click', () => { SFX.click(); openTeacherPanel(); });
      bar.querySelector('#tbOff').addEventListener('click', () => {
        SFX.click(); clearTeacherFlag(); toast('교사 모드 끄기 — 학생 화면으로 돌아왔습니다.');
      });
    }
    const i = teacherStepIndex(), n = teacherSteps().length;
    const prev = bar.querySelector('#tbPrev'), next = bar.querySelector('#tbNext');
    if (prev) prev.disabled = i <= 0;
    if (next) next.disabled = i < 0 || i >= n - 1;
  }

  function openTeacherLogin() {
    openModal(`
      <div class="modal-head"><h3>교사 메뉴</h3><button class="icon-btn" id="tlClose" type="button" aria-label="닫기">✕</button></div>
      <p class="muted small">교사용 비밀번호를 입력하세요. (학생 화면에는 표시되지 않습니다)</p>
      <div class="field"><input class="input big" id="tPass" type="password" inputmode="numeric" maxlength="8" autocomplete="off" placeholder="● ● ● ●"></div>
      <div class="modal-actions"><button class="btn btn-primary" id="tLogin" type="button">확인</button></div>`);
    $('#tlClose').addEventListener('click', closeModal);
    const pass = $('#tPass'); setTimeout(() => { try { pass.focus(); } catch (e) {} }, 60);
    const tryLogin = () => {
      const v = pass.value.trim();
      if (tryTeacherPassword(v)) { SFX.click(); unlockTeacher(v); openTeacherPanel(); }
      else { toast('비밀번호가 맞지 않습니다.'); pass.value = ''; pass.focus(); }
    };
    $('#tLogin').addEventListener('click', tryLogin);
    pass.addEventListener('keydown', (e) => { if (e.key === 'Enter') tryLogin(); });
  }

  function openTeacherPanel() {
    const remain = timerRemainMs();
    const curQ = state.phase === 'question' && !ui.solved ? currentQ() : null;
    const curCd = curQ ? Math.ceil(hintRemainMs(curQ) / 1000) : 0;
    const actsHtml = DATA.acts.map((act, ai) => `
      <div class="card tight" style="background:#0e131d; box-shadow:none">
        <div class="row" style="justify-content:space-between; align-items:center">
          <b>ACT ${ai + 1} · ${esc(act.title)}</b>
          <span class="muted small">${state.cleared[ai]}/${act.questions.length}</span>
        </div>
        <div class="row" style="margin-top:8px">
          <button class="btn btn-sm" data-tj-act="${ai}" type="button">ACT 시작 화면</button>
          <button class="btn btn-sm" data-tj-clear="${ai}" type="button">ACT 클리어 처리</button>
        </div>
        <div class="tq-list" style="margin-top:8px">
          ${act.questions.map((q, qi) => `<div class="tq"><div><div class="tname">Q${qi + 1}. ${esc(q.title)}</div><div class="tctx">${qi < state.cleared[ai] ? '통과' : (qi === state.cleared[ai] ? '현재' : '미통과')}</div></div><span class="tq-btns"><button class="btn tbtn" data-tj-hint="${ai}:${qi}" type="button">힌트 열기</button><button class="btn tbtn" data-tj-q="${ai}:${qi}" type="button">이 문제로 점프</button></span></div>`).join('')}
        </div>
      </div>`).join('');

    openModal(`
      <div class="modal-head"><h3>교사 메뉴 — 진행 제어</h3><button class="icon-btn" id="tpClose" type="button" aria-label="닫기">✕</button></div>
      <div class="card tight" style="background:#0e131d; box-shadow:none">
        <div class="row" style="justify-content:space-between; align-items:center">
          <span class="small">남은 시간 <b style="color:var(--amber); font-size:19px" id="tpRemain">${fmtClock(remain)}</b> ${state.pausedRemain != null ? '· ⏸ 일시정지됨' : ''}</span>
          <span class="small muted">${esc(state.student.no || '—')} ${esc(state.student.name || '—')} · 진행 ${solvedCount()}/${totalQuestions()} · 힌트 ${state.hintsUsed}</span>
        </div>
        <div class="row" style="margin-top:10px">
          <button class="btn btn-sm" id="tpReset90" type="button">타이머 90:00 리셋</button>
          <button class="btn btn-sm" id="tpAdd10" type="button">+10분</button>
          <button class="btn btn-sm" id="tpPause" type="button">${state.pausedRemain != null ? '▶ 재개' : '⏸ 일시정지'}</button>
          <button class="btn btn-sm btn-danger" id="tpWipe" type="button">전체 초기화</button>
        </div>
        <div class="row" style="margin-top:10px">
          <button class="btn btn-sm" id="tpHintInstant" type="button">${state.hintInstant ? '🔒 힌트 5·8분 잠금 복원' : '💡 힌트 즉시 열기 (전체)'}</button>
          <button class="btn btn-sm" id="tpHintReset" type="button">⏱ 현재 문제 힌트 5분 리셋</button>
          <span class="small muted" style="align-self:center">힌트 해금까지 <b style="color:var(--amber); font-size:16px" id="tpHintStat">${curQ ? (curCd > 0 ? curCd + '초' : '열림') : '문제 화면 아님'}</b>${state.hintInstant ? ' · 전체 즉시 열기 ON' : ''}</span>
        </div>
      </div>
      <div class="row" style="margin-top:12px">
        <button class="btn btn-primary" id="tpAnswers" type="button">전체 정답·해설 보기 (${totalQuestions()}문항)</button>
        <button class="btn" id="tpFinish" type="button">엔딩·인증서로 이동</button>
      </div>
      <div class="teacher-grid" style="margin-top:12px">${actsHtml}</div>`, true);

    $('#tpClose').addEventListener('click', closeModal);
    $('#tpReset90').addEventListener('click', () => {
      state.started = true; if (!state.startAt) state.startAt = Date.now();
      state.timerEnd = Date.now() + META.durationMin * 60000; state.pausedRemain = null; state.pausedBy = null; state.videoPaused = false; state.timeUpShown = false;
      save(); toast('타이머를 90:00으로 리셋했습니다.'); openTeacherPanel();
    });
    $('#tpAdd10').addEventListener('click', () => {
      if (state.pausedRemain != null) state.pausedRemain += 10 * 60000;
      else if (state.timerEnd) state.timerEnd += 10 * 60000;
      state.timeUpShown = false; save(); toast('10분을 추가했습니다.'); openTeacherPanel();
    });
    $('#tpPause').addEventListener('click', () => {
      if (!state.started) { toast('먼저 학생이 수사를 시작해야 합니다.'); return; }
      if (state.pausedRemain != null) { state.timerEnd = Date.now() + state.pausedRemain; state.pausedRemain = null; state.pausedBy = null; state.videoPaused = false; }
      else { state.pausedRemain = Math.max(0, state.timerEnd - Date.now()); state.pausedBy = 'teacher'; }
      save(); openTeacherPanel();
    });
    $('#tpWipe').addEventListener('click', () => {
      if (confirm('모든 진행 기록을 지우고 첫 화면으로 돌아갑니다. 계속할까요?')) { closeModal(); resetAll(); }
    });
    $('#tpAnswers').addEventListener('click', openAnswersModal);
    $('#tpFinish').addEventListener('click', () => {
      for (let i = 0; i < DATA.acts.length; i++) state.cleared[i] = DATA.acts[i].questions.length;
      state.act = DATA.acts.length - 1; state.q = DATA.acts[state.act].questions.length - 1;
      if (!state.started) { state.started = false; }
      if (!state.endedAt) state.endedAt = Date.now();
      if (!state.startAt) state.startAt = state.endedAt - 1;
      save(); closeModal(); go('finale');
    });
    // 힌트 즉시 열기(전체) 토글 · 현재 문제 5분 타이머 리셋 (교사용 시간 검증)
    $('#tpHintInstant').addEventListener('click', () => {
      state.hintInstant = !state.hintInstant; save();
      toast(state.hintInstant ? '힌트 즉시 열기 ON — 모든 문제에서 5분을 기다리지 않고 버튼이 보입니다.' : '힌트 잠금 복원 — 문제 진입 후 5분(결정적 단서 8분)이 지나면 열립니다.');
      openTeacherPanel();
      if (state.phase === 'question' && !ui.solved) render();
    });
    $('#tpHintReset').addEventListener('click', () => {
      if (state.phase !== 'question') { toast('문제 화면에서만 사용할 수 있습니다.'); return; }
      const q = currentQ(); if (!q) return;
      state.hintInstant = false;
      if (!state.hintReady) state.hintReady = {};
      state.hintReady[q.id] = false;
      state.qEnter[q.id] = Date.now();
      save(); closeModal(); render();
      if (q && Array.isArray(q.hintDelay) && q.hintDelay[0]) toast('현재 문제의 힌트 타이머를 ' + hintDelaySec(q) + '초로 다시 시작했습니다.');
      else toast('현재 문제의 힌트 타이머를 5분으로 다시 시작했습니다.');
    });
    const jumpQ = (a, qi, forceHint) => {
      const qid = DATA.acts[a].questions[qi].id;
      for (let i = 0; i < a; i++) state.cleared[i] = DATA.acts[i].questions.length;
      state.cleared[a] = Math.max(state.cleared[a] || 0, qi);
      state.act = a; state.q = qi; ui.currentQid = null; ui.solved = false; ui.lastFeedback = null; ui.sort = null;
      if (forceHint) { if (!state.hintReady) state.hintReady = {}; state.hintReady[qid] = true; }
      if (!state.started) { state.started = true; state.startAt = Date.now(); state.timerEnd = Date.now() + META.durationMin * 60000; }
      save(); closeModal(); go('question');
    };
    $$('[data-tj-act]', $('#modalRoot')).forEach((b) => b.addEventListener('click', () => {
      const a = Number(b.dataset.tjAct);
      for (let i = 0; i < a; i++) state.cleared[i] = DATA.acts[i].questions.length;
      state.act = a; state.q = state.cleared[a]; ui.currentQid = null; ui.solved = false; ui.lastFeedback = null; ui.sort = null;
      if (!state.started) { state.started = true; state.startAt = Date.now(); state.timerEnd = Date.now() + META.durationMin * 60000; }
      save(); closeModal(); go('actIntro');
    }));
    $$('[data-tj-q]', $('#modalRoot')).forEach((b) => b.addEventListener('click', () => {
      const [a, qi] = b.dataset.tjQ.split(':').map(Number);
      jumpQ(a, qi, false);
    }));
    $$('[data-tj-hint]', $('#modalRoot')).forEach((b) => b.addEventListener('click', () => {
      const [a, qi] = b.dataset.tjHint.split(':').map(Number);
      jumpQ(a, qi, true);
    }));
    $$('[data-tj-clear]', $('#modalRoot')).forEach((b) => b.addEventListener('click', () => {
      const a = Number(b.dataset.tjClear);
      for (let i = 0; i < a; i++) state.cleared[i] = DATA.acts[i].questions.length;
      state.cleared[a] = DATA.acts[a].questions.length;
      state.act = a;
      if (a === DATA.acts.length - 1 && !state.endedAt) state.endedAt = Date.now();
      if (!state.started) { state.started = true; state.startAt = Date.now(); state.timerEnd = Date.now() + META.durationMin * 60000; }
      save(); closeModal(); go(a <= 1 ? 'sealBreak' : 'actClear');
    }));
  }

  function openAnswersModal() {
    let notes = Array.isArray(teacherNotesCache) ? teacherNotesCache : [];
    if (!notes.length && sessionTeacherPass) {
      try { const obj = JSON.parse(decryptText(sessionTeacherPass, DATA.teacher.blob)); notes = obj.notes || []; teacherNotesCache = notes; saveTeacherFlag(); } catch (e) { notes = []; }
    }
    const byAct = DATA.acts.map((act) => ({ act, items: notes.filter((n) => n.act === act.id) }));
    openModal(`
      <div class="modal-head"><h3>전체 정답·해설 (${totalQuestions()}문항)</h3><button class="icon-btn" id="taClose" type="button" aria-label="닫기">✕</button></div>
      ${byAct.map(({ act, items }) => `
        <h3 style="margin-top:14px; color:var(--amber)">${esc(act.kicker)} — ${esc(act.title)}</h3>
        ${items.map((n, i) => `<div class="answer-item"><div class="a-q">${i + 1}. ${esc(n.title)} <span class="muted small">(${esc(n.id)})</span></div><div class="a-ans">정답: ${esc(n.answer)}</div><div class="a-ex">${esc(n.explanation)}</div></div>`).join('')}
      `).join('')}
      <div class="modal-actions"><button class="btn" id="taBack" type="button">← 교사 메뉴로</button></div>`, true);
    $('#taClose').addEventListener('click', closeModal);
    $('#taBack').addEventListener('click', () => openTeacherPanel());
  }

  // 로고 5연타 / Ctrl+Shift+T — 교사 모드가 이미 켜져 있으면 비밀번호 없이 바로 교사 패널
  $('#logoBtn').addEventListener('click', () => {
    const now = Date.now();
    logoClicks = logoClicks.filter((t) => now - t < 3500);
    logoClicks.push(now);
    if (logoClicks.length >= 5) { logoClicks = []; requestTeacherPanel(); }
  });
  // REC 5연속 탭(2.5초 이내) — 랜딩 상단 REC 배지 등 화면에 보이는 .rec 요소 어디서든 동작하는 공통 핸들러.
  // 학생 눈에는 버튼처럼 보이지 않도록 스타일·포커스·시각 피드백 없이 위임 리스너로만 반응한다.
  document.addEventListener('click', (e) => {
    const rec = e.target && e.target.closest ? e.target.closest('.rec') : null;
    if (!rec) return;
    const now = Date.now();
    recClicks = recClicks.filter((t) => now - t < REC_CLICK_WINDOW_MS);
    recClicks.push(now);
    if (recClicks.length >= REC_CLICKS_NEEDED) { recClicks = []; requestTeacherPanel(); }
  });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') { if (!$('#lightbox').hidden) closeLightbox(); else if ($('#modalRoot').innerHTML) closeModal(); }
    if ((e.ctrlKey || e.metaKey) && e.shiftKey && (e.key === 'T' || e.key === 't')) { e.preventDefault(); requestTeacherPanel(); }
    // 미로: 키보드 화살표로 한 칸씩 이동
    if (state.phase === 'question' && !ui.solved) {
      const q = currentQ();
      if (q && q.inputType === 'maze') {
        const map = { ArrowUp: 'up', ArrowDown: 'down', ArrowLeft: 'left', ArrowRight: 'right' };
        if (map[e.key]) { e.preventDefault(); ensureAudio(); mazeMove(q, DATA.acts[state.act], map[e.key]); }
      }
    }
  });

  /* ============================================================
     문제 복사·드래그 방지 (AI 치팅 방지 · 교사 모드 제외)
     — 화면 세로 스크롤(읽기)과 입력칸, a3q6 카드 드래그는 정상 작동
     ============================================================ */
  let copyWarnAt = 0;
  function isEditable(el) {
    return !!(el && el.closest && el.closest('input, textarea'));
  }
  function warnNoCopy() {
    const now = Date.now();
    if (now - copyWarnAt < 1800) return;
    copyWarnAt = now;
    toast('문제 내용과 단서 이미지는 복사할 수 없습니다.');
  }
  ['copy', 'cut', 'contextmenu', 'selectstart'].forEach((ev) => {
    document.addEventListener(ev, (e) => {
      if (teacherUnlocked || isEditable(e.target)) return;
      e.preventDefault();
      if (ev === 'copy' || ev === 'cut') warnNoCopy();
    });
  });
  document.addEventListener('dragstart', (e) => {
    if (teacherUnlocked) return;
    if (e.target && e.target.closest && e.target.closest('.sort-item')) return;
    e.preventDefault();
  });
  document.addEventListener('keydown', (e) => {
    if (teacherUnlocked || isEditable(e.target)) return;
    const mod = e.ctrlKey || e.metaKey;
    const k = (e.key || '').toLowerCase();
    if (mod && (k === 'c' || k === 'x' || k === 'a' || k === 's' || k === 'u')) {
      e.preventDefault();
      if (k === 'c' || k === 'x') warnNoCopy();
    }
  });

  /* ============================================================
     전역 이벤트 · 타이머 · 시작
     ============================================================ */
  $('#muteBtn').addEventListener('click', () => {
    state.muted = !state.muted; save(); renderHud();
    if (state.muted) stopAct1Drone(0.1); else SFX.click();
  });

  document.addEventListener('pointerdown', function onFirst() { ensureAudio(); document.removeEventListener('pointerdown', onFirst); }, { passive: true });

  window.addEventListener('beforeunload', save);

  setInterval(() => {
    updateTimerDisplay();
    updateSortTimer();
    updateHintTimer();
  }, 250);

  // 새로고침/재진입 이어하기: 이미 해결한 단계 다음의 ‘다음 미해결 문제’로 바로 이동한다.
  // 학번·이름, 진행도(cleared), 남은 시간(timerEnd/pausedRemain)은 저장된 상태 그대로 유지된다.
  function resumeNormalize() {
    if (!state.started) return;
    if (!DATA.acts[state.act]) { state.act = 0; state.q = 0; }
    const act = DATA.acts[state.act];
    const done = Math.max(0, Math.min(state.cleared[state.act] || 0, act.questions.length));
    if (state.phase === 'question') {
      if (state.q < done) state.q = done;                 // 이미 푼 문제를 지나 다음 미해결 문제로
      if (state.q >= act.questions.length) {              // 이 ACT의 마지막 문제까지 풀었다면: ACT 1·2는 바로 봉인 영상으로
        state.q = act.questions.length - 1;
        state.phase = state.act <= 1 ? 'sealBreak' : 'actClear';
      }
      ui.currentQid = null; ui.solved = false; ui.lastFeedback = null;
    } else if (state.phase === 'actClear' || state.phase === 'unlockVideo' || state.phase === 'sealBreak') {
      if (done < act.questions.length) { state.q = done; state.phase = 'question'; }
      ui.currentQid = null; ui.solved = false; ui.lastFeedback = null;
    }
  }

  // 시작
  (function init() {
    const qp = new URLSearchParams(location.search);
    if (qp.get('reset') === '1') {
      try { localStorage.removeItem(STORE_KEY); } catch (e) {}
      clearTeacherFlag();
      try { history.replaceState(null, '', location.pathname + location.hash); } catch (e) {}
    }
    loadTeacherFlag();
    const saved = loadState();
    if (saved) state = saved;
    if (!state.phase) state.phase = 'landing';
    resumeNormalize();
    render();
  })();

})();
