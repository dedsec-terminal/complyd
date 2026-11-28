// Background effect: a faint Conway's Game of Life field behind the UI.
// Respects prefers-reduced-motion, pauses on hidden tabs, reseeds when it stagnates.
(() => {
  const canvas = document.createElement("canvas");
  canvas.className = "fx-life";
  canvas.setAttribute("aria-hidden", "true");
  const scan = document.createElement("div");
  scan.className = "fx-scanlines";
  scan.setAttribute("aria-hidden", "true");
  document.body.prepend(scan);
  document.body.prepend(canvas);

  const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const ctx = canvas.getContext("2d");
  const CELL = 11;
  let cols = 0;
  let rows = 0;
  let grid = new Uint8Array(0);
  let next = new Uint8Array(0);
  let stale = 0;

  function seed() {
    for (let i = 0; i < grid.length; i += 1) grid[i] = Math.random() < 0.16 ? 1 : 0;
    stale = 0;
  }
  function resize() {
    canvas.width = window.innerWidth;
    canvas.height = window.innerHeight;
    cols = Math.ceil(canvas.width / CELL);
    rows = Math.ceil(canvas.height / CELL);
    grid = new Uint8Array(cols * rows);
    next = new Uint8Array(cols * rows);
    seed();
    draw();
  }
  function step() {
    let changes = 0;
    for (let y = 0; y < rows; y += 1) {
      for (let x = 0; x < cols; x += 1) {
        let n = 0;
        for (let dy = -1; dy <= 1; dy += 1) {
          for (let dx = -1; dx <= 1; dx += 1) {
            if (dx || dy) n += grid[((y + dy + rows) % rows) * cols + ((x + dx + cols) % cols)];
          }
        }
        const i = y * cols + x;
        const alive = grid[i] ? n === 2 || n === 3 : n === 3;
        next[i] = alive ? 1 : 0;
        if (next[i] !== grid[i]) changes += 1;
      }
    }
    [grid, next] = [next, grid];
    stale = changes < cols * rows * 0.002 ? stale + 1 : 0;
    if (stale > 40) seed();
  }
  function draw() {
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    ctx.fillStyle = "#ffffff";
    for (let y = 0; y < rows; y += 1) {
      for (let x = 0; x < cols; x += 1) if (grid[y * cols + x]) ctx.fillRect(x * CELL + 1, y * CELL + 1, CELL - 2, CELL - 2);
    }
  }
  let last = 0;
  function loop(t) {
    if (!document.hidden && t - last > 160) {
      step();
      draw();
      last = t;
    }
    requestAnimationFrame(loop);
  }
  window.addEventListener("resize", () => {
    clearTimeout(resize.t);
    resize.t = setTimeout(resize, 200);
  });
  resize();
  if (!reduce) requestAnimationFrame(loop);
})();
