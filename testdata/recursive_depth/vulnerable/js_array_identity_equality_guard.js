function f(items) {
  if (items == []) return;
  return f(items.slice(1));
}

module.exports = { f };
