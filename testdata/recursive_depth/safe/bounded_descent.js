function parseGroup(stream, depth = 0, maxDepth = 1000) {
  if (depth > maxDepth) {
    throw new Error("nested too deeply");
  }
  if (stream.peek() === "(") {
    stream.advance();
    return parseGroup(stream, depth + 1, maxDepth);
  }
  return stream.peek();
}

module.exports = { parseGroup };
