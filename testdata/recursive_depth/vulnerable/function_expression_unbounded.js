const walk = function (node) {
  return walk(node.child);
};

module.exports = { walk };
