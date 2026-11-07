const walk = (node, depth = 0, maxDepth = 1000) => {
  if (depth > maxDepth) {
    return node;
  }
  return walk(node.child, depth + 1, maxDepth);
};

module.exports = { walk };
