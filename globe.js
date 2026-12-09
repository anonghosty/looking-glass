/* SPDX-License-Identifier: AGPL-3.0-only
   Looking Glass home page: a turning globe of the world's countries drawn as particles (WebGL, no libraries).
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
  }).then(build).catch(fail);

  function build(buf) {
    var dv = new DataView(buf), nLand = Math.floor(buf.byteLength / 5), step = small ? 2 : 1;
    var landN = Math.ceil(nLand / step), seaN = small ? 5000 : 11000, N = landN + seaN;
    var home = new Float32Array(N * 3), col = new Float32Array(N * 3), base = new Float32Array(N), jit = new Float32Array(N * 3);
    var i = 0, k, s = 7;
    function rnd() { s = (s * 16807) % 2147483647; return s / 2147483647; }
    for (k = 0; k < nLand; k += step) {
      var lat = dv.getInt16(k * 5, true) / 100 * RAD, lon = dv.getInt16(k * 5 + 2, true) / 100 * RAD, c = PAL[dv.getUint8(k * 5 + 4) % PAL.length];
      if (lat < -56 * RAD) continue;                 // no Antarctic sliver (as on the sign-in globe)
      var tone = 0.9 + rnd() * 0.25;
      home[i * 3] = Math.cos(lat) * Math.sin(lon); home[i * 3 + 1] = Math.sin(lat); home[i * 3 + 2] = Math.cos(lat) * Math.cos(lon);
      col[i * 3] = c[0] * tone; col[i * 3 + 1] = c[1] * tone; col[i * 3 + 2] = c[2] * tone; base[i] = 1.45; i++;
    }
    var GA = Math.PI * (3 - Math.sqrt(5));
    for (k = 0; k < seaN; k++) {                     // the sea: an even, dim blue dot field
      var y = 1 - (k / (seaN - 1)) * 2, r = Math.sqrt(1 - y * y), th = k * GA;
      home[i * 3] = Math.cos(th) * r; home[i * 3 + 1] = y; home[i * 3 + 2] = Math.sin(th) * r;
      col[i * 3] = 0.14; col[i * 3 + 1] = 0.26; col[i * 3 + 2] = 0.62; base[i] = 0.7; i++;
    }
    for (k = 0; k < N * 3; k++) jit[k] = rnd() - 0.5;
    run(i, home, col.subarray(0, i * 3), base, jit);  // i = the dots actually placed
  }

  function run(N, home, col, base, jit) {
    function shader(type, src) {
      var sh = gl.createShader(type); gl.shaderSource(sh, src); gl.compileShader(sh);
      return gl.getShaderParameter(sh, gl.COMPILE_STATUS) ? sh : null;
    }
    var vs = shader(gl.VERTEX_SHADER,
      "attribute vec2 p;attribute vec2 sb;attribute vec3 c;varying vec3 vc;" +
      "void main(){gl_Position=vec4(p,0.0,1.0);gl_PointSize=sb.x;vc=c*sb.y;}");
    var fs = shader(gl.FRAGMENT_SHADER,
      "precision mediump float;varying vec3 vc;" +
      "void main(){vec2 d=gl_PointCoord-0.5;float r=dot(d,d);if(r>0.25)discard;" +
      "float a=smoothstep(0.25,0.02,r);gl_FragColor=vec4(vc*a,a);}");
    if (!vs || !fs) { fail(); return; }
    var prog = gl.createProgram();
    gl.attachShader(prog, vs); gl.attachShader(prog, fs); gl.linkProgram(prog);
    if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) { fail(); return; }
    gl.useProgram(prog);
    var pos = new Float32Array(N * 2), sb = new Float32Array(N * 2);
    function buffer(name, size, data, usage) {
      var b = gl.createBuffer(), loc = gl.getAttribLocation(prog, name);
      gl.bindBuffer(gl.ARRAY_BUFFER, b); gl.bufferData(gl.ARRAY_BUFFER, data, usage);
      gl.enableVertexAttribArray(loc); gl.vertexAttribPointer(loc, size, gl.FLOAT, false, 0, 0);
      return b;
    }
    var bPos = buffer("p", 2, pos, gl.DYNAMIC_DRAW), bSb = buffer("sb", 2, sb, gl.DYNAMIC_DRAW);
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
    if (!reduce) {
      canvas.addEventListener("pointermove", function (e) {
        var p = at(e);
        mv = Math.min(80, mv * 0.6 + Math.hypot(p[0] - lx, p[1] - ly) * 0.4); lx = p[0]; ly = p[1]; mx = p[0]; my = p[1];
        if (drag) { var dx = (p[0] - drag[0]) / R; yaw += dx; vYaw = dx; pitch = Math.max(-0.9, Math.min(0.9, pitch + (p[1] - drag[1]) / R)); drag = p; lastInput = performance.now(); }
      });
      canvas.addEventListener("pointerdown", function (e) { drag = at(e); try { canvas.setPointerCapture(e.pointerId); } catch (x) { /* ignore */ } });
      window.addEventListener("pointerup", function () { drag = null; });
      canvas.addEventListener("pointerleave", function () { mx = my = -1e9; mv = 0; });
    }

    var LX = -0.45, LY = 0.5, LZ = 0.74;                  // light from the upper left, like the app's sign-in globe
    var last = 0;
    function frame(time) {
      var dt = last ? Math.min(0.05, (time - last) / 1000) : 0.016; last = time;
      if (!drag) { yaw += vYaw; vYaw *= 0.95; if (time - lastInput > 1500) yaw += dt * 0.16; }
      var cy_ = Math.cos(yaw), sy_ = Math.sin(yaw), cp = Math.cos(pitch), sp = Math.sin(pitch);
      var cx0 = W * 0.5, cy0 = H * 0.5, ps = 2.6 * dpr * (small ? 1.25 : 1);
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
        sb[n * 2] = ps * (0.75 + 0.35 * Math.max(0, z2)) * (1 + h * 0.6); sb[n * 2 + 1] = Math.min(2.0, br);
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
