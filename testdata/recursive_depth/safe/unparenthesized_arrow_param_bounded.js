const f = n => {
  if (n >= 10) return;
  return f(n + 1);
};

module.exports = { f };
