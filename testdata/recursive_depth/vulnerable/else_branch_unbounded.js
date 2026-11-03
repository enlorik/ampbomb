function inf(depth, limit = 1000) {
  if (depth > limit) {
    return depth;
  } else {
    return inf(depth - 1, limit);
  }
}

module.exports = { inf };
