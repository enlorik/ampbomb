function parseGroup(stream) {
  if (stream.peek() === "(") {
    stream.advance();
    return parseGroup(stream);
  }
  return stream.peek();
}

module.exports = { parseGroup };
