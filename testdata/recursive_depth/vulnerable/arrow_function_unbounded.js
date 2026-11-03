const walk = (node) => walk(node.child);

module.exports = { walk };
