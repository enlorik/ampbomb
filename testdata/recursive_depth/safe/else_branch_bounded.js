function bar(x, depth = 0, maxDepth = 1000) {
  if (depth > maxDepth) {
    return x;
  } else {
    return bar(x, depth + 1, maxDepth);
  }
}

module.exports = { bar };
