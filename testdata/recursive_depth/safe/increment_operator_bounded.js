function f(n, maxN = 10) {
  if (n >= maxN) return;
  n++;
  f(n, maxN);
}

module.exports = { f };
