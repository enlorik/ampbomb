function f(n, maxN = 10) {
  if (n === maxN) return;
  f(n + 1, maxN);
}

module.exports = { f };
