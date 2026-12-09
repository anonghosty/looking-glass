/* SPDX-License-Identifier: AGPL-3.0-only
   Looking Glass home page: a turning globe of the world's countries drawn as coloured 0s and 1s (WebGL, no libraries).
   Moving the cursor (or a finger) through it disassembles the particles; they stream away and drift back into place.
   Drag to spin it. Respects prefers-reduced-motion (one still frame), pauses when hidden or scrolled away, and
   leaves the page as it is when WebGL is missing. Loads one file from this site (globe.bin) and nothing else.
   globe.bin: per land dot int16 lat*100, int16 lon*100, uint8 colour; baked from Natural Earth land (via world-atlas)
   and geoBoundaries country shapes, the same map data Looking Glass ships. */
(function () {
  "use strict";
  var canvas = document.getElementById("lg-globe");
  if (!canvas) return;
  var stage = canvas.parentNode;
  function fail() { stage.classList.add("no-webgl"); }
  var gl = canvas.getContext("webgl", { alpha: true, antialias: false, premultipliedAlpha: true });
  if (!gl) { fail(); return; }
  var reduce = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  var small = Math.min(window.innerWidth, window.innerHeight) < 700;
  var RAD = Math.PI / 180;

  // the Looking Glass palette (app.css and the documentation theme); neighbouring countries get different colours
  var PAL = [[0.36, 0.55, 0.94], [0.55, 0.36, 0.96], [0.13, 0.76, 0.65], [0.96, 0.71, 0.29],
             [0.94, 0.36, 0.42], [0.19, 0.64, 0.42], [0.62, 0.55, 0.99]];

  fetch("globe.bin", { credentials: "omit" }).then(function (r) {
    if (!r.ok) throw new Error("globe.bin " + r.status);
    return r.arrayBuffer();
  }).then(function (buf) {                          // the digits use the page's own mono font: wait for it first
    var f = document.fonts && document.fonts.load ? document.fonts.load("600 50px \"Geist Mono\"").catch(function () {}) : null;
    return f ? f.then(function () { return buf; }) : buf;
  }).then(build).catch(fail);

  function build(buf) {
    var dv = new DataView(buf), nLand = Math.floor(buf.byteLength / 5), step = Math.max(1, Math.round(nLand / (small ? 1700 : 3200)));
    var landN = Math.ceil(nLand / step), seaN = small ? 650 : 1300, N = landN + seaN;
    var home = new Float32Array(N * 3), col = new Float32Array(N * 3), base = new Float32Array(N), digit = new Float32Array(N), jit = new Float32Array(N * 3);
    var i = 0, k, s = 7;
    function rnd() { s = (s * 16807) % 2147483647; return s / 2147483647; }
    for (k = 0; k < nLand; k += step) {
      var lat = dv.getInt16(k * 5, true) / 100 * RAD, lon = dv.getInt16(k * 5 + 2, true) / 100 * RAD, c = PAL[dv.getUint8(k * 5 + 4) % PAL.length];
      if (lat < -56 * RAD) continue;                 // no Antarctic sliver (as on the sign-in globe)
      var tone = 0.9 + rnd() * 0.25;
      home[i * 3] = Math.cos(lat) * Math.sin(lon); home[i * 3 + 1] = Math.sin(lat); home[i * 3 + 2] = Math.cos(lat) * Math.cos(lon);
      col[i * 3] = c[0] * tone; col[i * 3 + 1] = c[1] * tone; col[i * 3 + 2] = c[2] * tone; base[i] = 1.45; digit[i] = rnd() < 0.5 ? 0 : 1; i++;
    }
    var GA = Math.PI * (3 - Math.sqrt(5));
    for (k = 0; k < seaN; k++) {                     // the sea: an even, dim blue dot field
      var y = 1 - (k / (seaN - 1)) * 2, r = Math.sqrt(1 - y * y), th = k * GA;
      home[i * 3] = Math.cos(th) * r; home[i * 3 + 1] = y; home[i * 3 + 2] = Math.sin(th) * r;
      col[i * 3] = 0.14; col[i * 3 + 1] = 0.26; col[i * 3 + 2] = 0.62; base[i] = 0.75; digit[i] = rnd() < 0.5 ? 0 : 1; i++;
    }
    for (k = 0; k < N * 3; k++) jit[k] = rnd() - 0.5;
    run(i, home, col.subarray(0, i * 3), base, digit, jit);  // i = the dots actually placed
  }

  function run(N, home, col, base, digit, jit) {
    function shader(type, src) {
      var sh = gl.createShader(type); gl.shaderSource(sh, src); gl.compileShader(sh);
      return gl.getShaderParameter(sh, gl.COMPILE_STATUS) ? sh : null;
    }
    var vs = shader(gl.VERTEX_SHADER,
      "attribute vec2 p;attribute vec3 sb;attribute vec3 c;varying vec3 vc;varying float vg;" +
      "void main(){gl_Position=vec4(p,0.0,1.0);gl_PointSize=sb.x;vc=c*sb.y;vg=sb.z;}");
    var fs = shader(gl.FRAGMENT_SHADER,
      "precision mediump float;uniform sampler2D t;varying vec3 vc;varying float vg;" +
      "void main(){float a=texture2D(t,vec2((gl_PointCoord.x+vg)*0.5,gl_PointCoord.y)).a;if(a<0.02)discard;" +
      "gl_FragColor=vec4(vc*a,a);}");
    if (!vs || !fs) { fail(); return; }
    var prog = gl.createProgram();
    gl.attachShader(prog, vs); gl.attachShader(prog, fs); gl.linkProgram(prog);
    if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) { fail(); return; }
    gl.useProgram(prog);
    // the two glyphs, drawn once in the page's own mono font into a small texture (nothing is loaded for it)
    var g2 = document.createElement("canvas"); g2.width = 128; g2.height = 64;
    var cx = g2.getContext("2d"); cx.fillStyle = "#fff"; cx.textAlign = "center"; cx.textBaseline = "middle";
    cx.font = "600 50px \"Geist Mono\", ui-monospace, Consolas, monospace"; cx.fillText("0", 32, 34); cx.fillText("1", 96, 34);
    var tex = gl.createTexture(); gl.bindTexture(gl.TEXTURE_2D, tex);
    gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, gl.RGBA, gl.UNSIGNED_BYTE, g2); gl.generateMipmap(gl.TEXTURE_2D);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR_MIPMAP_LINEAR); gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE); gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
    gl.uniform1i(gl.getUniformLocation(prog, "t"), 0);
    var pos = new Float32Array(N * 2), sb = new Float32Array(N * 3);
    function buffer(name, size, data, usage) {
      var b = gl.createBuffer(), loc = gl.getAttribLocation(prog, name);
      gl.bindBuffer(gl.ARRAY_BUFFER, b); gl.bufferData(gl.ARRAY_BUFFER, data, usage);
      gl.enableVertexAttribArray(loc); gl.vertexAttribPointer(loc, size, gl.FLOAT, false, 0, 0);
      return b;
    }
    var bPos = buffer("p", 2, pos, gl.DYNAMIC_DRAW), bSb = buffer("sb", 3, sb, gl.DYNAMIC_DRAW);
    buffer("c", 3, col, gl.STATIC_DRAW);
    gl.enable(gl.BLEND); gl.blendFunc(gl.ONE, gl.ONE_MINUS_SRC_ALPHA);
    gl.clearColor(0, 0, 0, 0);

    var W = 1, H = 1, dpr = 1, R = 1;
    function resize() {
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      var b = canvas.getBoundingClientRect();
      W = Math.max(1, Math.round(b.width * dpr)); H = Math.max(1, Math.round(b.height * dpr));
      canvas.width = W; canvas.height = H; gl.viewport(0, 0, W, H);
      R = Math.min(W, H) * 0.42;
    }
    resize();
    window.addEventListener("resize", function () { resize(); if (reduce) frame(0); });

    // state: each dot's 2D offset from its place on the globe, and its speed (the disassembly)
    var off = new Float32Array(N * 2), vel = new Float32Array(N * 2), heat = new Float32Array(N);
    var yaw = -0.35, pitch = 0.32, vYaw = 0, drag = null, lastInput = -1e9;
    var mx = -1e9, my = -1e9, lx = 0, ly = 0, mv = 0;
    function at(e) { var b = canvas.getBoundingClientRect(); return [(e.clientX - b.left) * dpr, (e.clientY - b.top) * dpr]; }
    // phones: the page scrolls freely over the globe (no dragging); a tap scatters the digits where it lands
    if (!reduce) {
      canvas.addEventListener("pointerdown", function (e) {
        if (e.pointerType !== "touch") return;
        var p = at(e); mx = p[0]; my = p[1]; lx = p[0]; ly = p[1]; mv = 40;
        setTimeout(function () { mx = my = -1e9; }, 260);
      });
      canvas.addEventListener("pointermove", function (e) {
        if (e.pointerType === "touch") return;
        var p = at(e);
        mv = Math.min(80, mv * 0.6 + Math.hypot(p[0] - lx, p[1] - ly) * 0.4); lx = p[0]; ly = p[1]; mx = p[0]; my = p[1];
        if (drag) { var dx = (p[0] - drag[0]) / R; yaw += dx; vYaw = dx; pitch = Math.max(-0.9, Math.min(0.9, pitch + (p[1] - drag[1]) / R)); drag = p; lastInput = performance.now(); }
      });
      canvas.addEventListener("pointerdown", function (e) { if (e.pointerType === "touch") return; drag = at(e); try { canvas.setPointerCapture(e.pointerId); } catch (x) { /* ignore */ } });
      window.addEventListener("pointerup", function () { drag = null; });
      window.addEventListener("pointercancel", function () { drag = null; });
      canvas.addEventListener("pointerleave", function () { mx = my = -1e9; mv = 0; });
    }

    var LX = -0.45, LY = 0.5, LZ = 0.74;                  // light from the upper left, like the app's sign-in globe
    var last = 0;
    function frame(time) {
      var dt = last ? Math.min(0.05, (time - last) / 1000) : 0.016; last = time;
      if (!drag) { yaw += vYaw; vYaw *= 0.95; if (time - lastInput > 1500) yaw += dt * 0.16; }
      var cy_ = Math.cos(yaw), sy_ = Math.sin(yaw), cp = Math.cos(pitch), sp = Math.sin(pitch);
      var cx0 = W * 0.5, cy0 = H * 0.5, ps = (small ? 11 : 14) * dpr;
      var RR = 110 * dpr, RR2 = RR * RR, push = 2.2 + mv * 0.5;
      for (var n = 0; n < N; n++) {
        var x = home[n * 3], y = home[n * 3 + 1], z = home[n * 3 + 2];
        var x1 = x * cy_ + z * sy_, z1 = -x * sy_ + z * cy_;
        var y2 = y * cp - z1 * sp, z2 = y * sp + z1 * cp;
        var hx = cx0 + x1 * R, hy = cy0 - y2 * R;
        var ox = off[n * 2], oy = off[n * 2 + 1], vx = vel[n * 2], vy = vel[n * 2 + 1], h = heat[n];
        if (z2 > -0.05) {                                  // only the facing side can be struck
          var dx = hx + ox - mx, dy = hy + oy - my, d2 = dx * dx + dy * dy;
          if (d2 < RR2) {
            var d = Math.sqrt(d2) + 0.001, f = push * (1 - d / RR) * (1 - d / RR);
            // blown outward, swirled and lifted, each dot a little differently: the disassembly
            vx += (dx / d * 1.0 - dy / d * 0.6 * jit[n * 3 + 2] + jit[n * 3] * 1.6) * f;
            vy += (dy / d * 1.0 + dx / d * 0.6 * jit[n * 3 + 2] + jit[n * 3 + 1] * 1.6) * f - f * 0.9;
            h = Math.min(1, h + f * 0.12);
            if (f > 0.4 && jit[n * 3 + 2] > 0.2) digit[n] = 1 - digit[n];   // struck digits flip
          }
        }
        vx = (vx - ox * 0.012) * 0.94; vy = (vy - oy * 0.012) * 0.94 - h * 0.08;   // drift, then home
        ox += vx; oy += vy; h *= 0.985;
        off[n * 2] = ox; off[n * 2 + 1] = oy; vel[n * 2] = vx; vel[n * 2 + 1] = vy; heat[n] = h;
        var lit = 0.62 + 0.5 * Math.max(0, x1 * LX + y2 * LY + z2 * LZ);
        var face = z2 >= 0 ? 1 : Math.max(0, 1 + z2 * 6) * 0.12;   // the far side barely shows through
        var loose = Math.min(1, Math.hypot(ox, oy) / (60 * dpr));
        var br = base[n] * Math.max(face, loose * 0.8) * (lit + h * 0.9);
        pos[n * 2] = (hx + ox) / W * 2 - 1; pos[n * 2 + 1] = 1 - (hy + oy) / H * 2;
        if (!reduce && (n + (time | 0)) % 997 === 0) digit[n] = 1 - digit[n];   // a slow flicker of data
        sb[n * 3] = ps * (0.75 + 0.35 * Math.max(0, z2)) * (1 + h * 0.4); sb[n * 3 + 1] = Math.min(2.0, br); sb[n * 3 + 2] = digit[n];
      }
      mv *= 0.9;
      gl.bindBuffer(gl.ARRAY_BUFFER, bPos); gl.bufferSubData(gl.ARRAY_BUFFER, 0, pos);
      gl.bindBuffer(gl.ARRAY_BUFFER, bSb); gl.bufferSubData(gl.ARRAY_BUFFER, 0, sb);
      gl.clear(gl.COLOR_BUFFER_BIT); gl.drawArrays(gl.POINTS, 0, N);
    }
    stage.classList.add("ready");
    if (reduce) { frame(0); return; }
    var visible = true, running = false;
    function loop(t) { if (!visible || document.hidden) { running = false; return; } frame(t); requestAnimationFrame(loop); }
    function go() { if (!running) { running = true; requestAnimationFrame(loop); } }
    if ("IntersectionObserver" in window) {
      new IntersectionObserver(function (es) { visible = es[0].isIntersecting; if (visible) go(); }).observe(canvas);
    }
    document.addEventListener("visibilitychange", function () { if (!document.hidden) go(); });
    go();
  }
})();
